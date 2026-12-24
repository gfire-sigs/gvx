// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package netstack

import (
	"bytes"
	stdcontext "context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/veth"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/waiter"
)

type savedNamespaceBundle struct {
	RootNS   *inet.Namespace
	ChildNS  *inet.Namespace
	ListenWQ *waiter.Queue
	ListenEP tcpip.Endpoint
}

func (*savedNamespaceBundle) StateTypeName() string {
	return "pkg/sentry/socket/netstack.savedNamespaceBundle"
}

func (*savedNamespaceBundle) StateFields() []string {
	return []string{"RootNS", "ChildNS", "ListenWQ", "ListenEP"}
}

func (b *savedNamespaceBundle) StateSave(sink state.Sink) {
	sink.Save(0, &b.RootNS)
	sink.Save(1, &b.ChildNS)
	sink.Save(2, &b.ListenWQ)
	sink.Save(3, &b.ListenEP)
}

func (b *savedNamespaceBundle) StateLoad(_ stdcontext.Context, src state.Source) {
	src.Load(0, &b.RootNS)
	src.Load(1, &b.ChildNS)
	src.Load(2, &b.ListenWQ)
	src.Load(3, &b.ListenEP)
}

func init() {
	state.RegisterNoHooks((*savedNamespaceBundle)(nil))
	state.RegisterNoHooks((*childConnDeadlockBundle)(nil))
}

func newTestRootNetstack(t *testing.T) *Stack {
	t.Helper()
	st, err := NewStackCreator(nil).CreateStack()
	if err != nil {
		t.Fatalf("CreateStack: %v", err)
	}
	return st.(*Stack)
}

func TestRestoreRootStackPreservesChildNetworkNamespace(t *testing.T) {
	ctx := context.Background()
	userNS := auth.NewRootUserNamespace()

	rootStack := newTestRootNetstack(t)
	defer rootStack.Destroy()
	creator := NewStackCreator(rootStack)
	rootNS := inet.NewRootNamespace(rootStack, creator, userNS)
	defer rootNS.Destroy(ctx)

	childNS := rootNS.NewNetworkNamespace(userNS)
	defer childNS.Destroy(ctx)

	if childNS.Stack() == nil || childNS.Stack() == rootNS.Stack() {
		t.Fatalf("before save: childNS.Stack() = %v, want non-nil stack distinct from root %v", childNS.Stack(), rootNS.Stack())
	}

	childStack := childNS.Stack().(*Stack)
	const customNICID = 2
	vethRootEP, vethChildEP := veth.NewPair(defaultMTU, veth.DefaultBacklogSize)
	defer vethRootEP.Close()
	if err := rootStack.Stack.CreateNICWithOptions(customNICID, newVethNICEndpoint(vethRootEP), stack.NICOptions{
		Name:   "veth0",
		Kind:   "veth",
		MinMTU: ethernetMinMTU,
		MaxMTU: ethernetMaxMTU,
	}); err != nil {
		t.Fatalf("CreateNICWithOptions(veth0): %s", err)
	}
	rootAddr := inet.InterfaceAddr{
		Family:    linux.AF_INET,
		PrefixLen: 24,
		Addr:      []byte{192, 168, 50, 1},
	}
	if err := rootStack.AddInterfaceAddr(ctx, customNICID, rootAddr); err != nil {
		t.Fatalf("AddInterfaceAddr(192.168.50.1/24): %v", err)
	}
	if err := childStack.Stack.CreateNICWithOptions(customNICID, newVethNICEndpoint(vethChildEP), stack.NICOptions{
		Name:   "veth1",
		Kind:   "veth",
		MinMTU: ethernetMinMTU,
		MaxMTU: ethernetMaxMTU,
	}); err != nil {
		t.Fatalf("CreateNICWithOptions(veth1): %s", err)
	}
	childAddr := inet.InterfaceAddr{
		Family:    linux.AF_INET,
		PrefixLen: 24,
		Addr:      []byte{192, 168, 50, 2},
	}
	if err := childStack.AddInterfaceAddr(ctx, customNICID, childAddr); err != nil {
		t.Fatalf("AddInterfaceAddr(192.168.50.2/24): %v", err)
	}

	customRouteMsg := buildRouteNetlinkMessage(t, linux.RTM_NEWROUTE, linux.NLM_F_CREATE|linux.NLM_F_EXCL, linux.RouteMessage{
		Family:   linux.AF_INET,
		DstLen:   16,
		Protocol: linux.RTPROT_STATIC,
		Scope:    linux.RT_SCOPE_UNIVERSE,
		Type:     linux.RTN_UNICAST,
	}, func(m *nlmsg.Message) {
		m.PutAttr(linux.RTA_DST, primitive.AsByteSlice([]byte{10, 99, 0, 0}))
		m.PutAttr(linux.RTA_GATEWAY, primitive.AsByteSlice([]byte{192, 168, 50, 1}))
		oif := primitive.Int32(customNICID)
		m.PutAttr(linux.RTA_OIF, &oif)
	})
	if err := childStack.NewRoute(ctx, customRouteMsg); err != nil {
		t.Fatalf("NewRoute(10.99.0.0/16): %v", err)
	}

	const listenPort = 18080
	var listenWQ waiter.Queue
	listenEP, tcpErr := childStack.Stack.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &listenWQ)
	if tcpErr != nil {
		t.Fatalf("NewEndpoint(TCP): %s", tcpErr)
	}
	defer listenEP.Close()
	if err := listenEP.Bind(tcpip.FullAddress{
		NIC:  customNICID,
		Addr: tcpip.AddrFrom4([4]byte{192, 168, 50, 2}),
		Port: listenPort,
	}); err != nil {
		t.Fatalf("listenEP.Bind: %s", err)
	}
	if err := listenEP.Listen(16); err != nil {
		t.Fatalf("listenEP.Listen: %s", err)
	}

	orig := savedNamespaceBundle{
		RootNS:   rootNS,
		ChildNS:  childNS,
		ListenWQ: &listenWQ,
		ListenEP: listenEP,
	}

	rootStack.SetRemoveConf(true)
	rootStack.Pause()
	var buf bytes.Buffer
	_, saveErr := state.Save(ctx, &buf, &orig)
	rootStack.Resume()
	if saveErr != nil {
		t.Fatalf("state.Save: %v", saveErr)
	}

	var restored savedNamespaceBundle
	if _, err := state.Load(ctx, bytes.NewReader(buf.Bytes()), &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer func() {
		if restored.ListenEP != nil {
			restored.ListenEP.Close()
		}
		if restored.ChildNS != nil {
			restored.ChildNS.Destroy(ctx)
		}
		if restored.RootNS != nil {
			restored.RootNS.Destroy(ctx)
		}
	}()

	freshRoot := newTestRootNetstack(t)
	defer freshRoot.Destroy()
	restored.RootNS.RestoreRootStack(freshRoot)

	if restored.RootNS.Stack() == nil {
		t.Fatal("after RestoreRootStack: restored.RootNS.Stack() is nil")
	}
	if restored.ChildNS.Stack() == nil {
		t.Fatal("after RestoreRootStack: restored.ChildNS.Stack() is nil")
	}
	if restored.ChildNS.Stack() == restored.RootNS.Stack() {
		t.Fatal("after RestoreRootStack: child namespace shares the root stack")
	}

	rootIfaces := restored.RootNS.Stack().Interfaces()
	if rootIfaces[1].Name != "lo" || rootIfaces[customNICID].Name != "veth0" {
		t.Fatalf("restored root Interfaces() = %+v, want lo on 1 and veth0 on %d", rootIfaces, customNICID)
	}
	ifaces := restored.ChildNS.Stack().Interfaces()
	if ifaces[1].Name != "lo" || ifaces[customNICID].Name != "veth1" {
		t.Fatalf("restored child Interfaces() = %+v, want lo on 1 and veth1 on %d", ifaces, customNICID)
	}

	var sawCustomIP bool
	for _, a := range restored.ChildNS.Stack().InterfaceAddrs()[customNICID] {
		if a.Family == linux.AF_INET && a.PrefixLen == 24 && bytes.Equal(a.Addr, []byte{192, 168, 50, 2}) {
			sawCustomIP = true
			break
		}
	}
	if !sawCustomIP {
		t.Fatalf("restored child InterfaceAddrs()[%d] = %+v, missing 192.168.50.2/24", customNICID, restored.ChildNS.Stack().InterfaceAddrs()[customNICID])
	}

	var sawCustomRoute bool
	for _, rt := range restored.ChildNS.Stack().RouteTable() {
		if bytes.Equal(rt.DstAddr, []byte{10, 99, 0, 0}) && rt.DstLen == 16 && bytes.Equal(rt.GatewayAddr, []byte{192, 168, 50, 1}) && rt.OutputInterface == customNICID {
			sawCustomRoute = true
			break
		}
	}
	if !sawCustomRoute {
		t.Fatalf("restored child RouteTable() = %+v, missing 10.99.0.0/16 via 192.168.50.1 on NIC %d", restored.ChildNS.Stack().RouteTable(), customNICID)
	}

	restoredRootStack := restored.RootNS.Stack().(*Stack)
	var clientWQ waiter.Queue
	clientEP, clientErr := restoredRootStack.Stack.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &clientWQ)
	if clientErr != nil {
		t.Fatalf("NewEndpoint(client): %s", clientErr)
	}
	defer clientEP.Close()

	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.WritableEvents)
	clientWQ.EventRegister(&waitEntry)
	defer clientWQ.EventUnregister(&waitEntry)

	acceptWaitEntry, acceptNotifyCh := waiter.NewChannelEntry(waiter.ReadableEvents)
	restored.ListenWQ.EventRegister(&acceptWaitEntry)
	defer restored.ListenWQ.EventUnregister(&acceptWaitEntry)

	connErr := clientEP.Connect(tcpip.FullAddress{
		NIC:  customNICID,
		Addr: tcpip.AddrFrom4([4]byte{192, 168, 50, 2}),
		Port: listenPort,
	})
	if _, ok := connErr.(*tcpip.ErrConnectStarted); ok {
		<-notifyCh
		connErr = nil
	}
	if connErr != nil {
		t.Fatalf("clientEP.Connect to restored child listener: %s", connErr)
	}

	var acceptedEP tcpip.Endpoint
	for {
		var acceptErr tcpip.Error
		acceptedEP, _, acceptErr = restored.ListenEP.Accept(nil)
		if _, ok := acceptErr.(*tcpip.ErrWouldBlock); ok {
			<-acceptNotifyCh
			continue
		}
		if acceptErr != nil {
			t.Fatalf("restored.ListenEP.Accept: %s", acceptErr)
		}
		break
	}
	defer acceptedEP.Close()

	if restored.ChildNS.Creator() == nil {
		t.Fatal("restored.ChildNS.Creator() is nil after RestoreRootStack")
	}
	grandchildNS := restored.ChildNS.NewNetworkNamespace(userNS)
	defer grandchildNS.Destroy(ctx)
	if grandchildNS.Stack() == nil {
		t.Fatal("grandchildNS.Stack() is nil after creating child namespace from restored child")
	}
	if grandchildNS.Stack() == restored.ChildNS.Stack() || grandchildNS.Stack() == restored.RootNS.Stack() {
		t.Fatal("grandchildNS.Stack() aliases parent or root stack")
	}
}

func TestRestoreRootStackWithTestStackCreator(t *testing.T) {
	ctx := context.Background()
	userNS := auth.NewRootUserNamespace()

	rootTestStack := inet.NewTestStack()
	rootNS := inet.NewRootNamespace(rootTestStack, rootTestStack.RestoreNetworkNamespaceCreator(), userNS)
	defer rootNS.Destroy(ctx)

	childNS := rootNS.NewNetworkNamespace(userNS)
	defer childNS.Destroy(ctx)
	childTestStack := childNS.Stack().(*inet.TestStack)
	childTestStack.InterfacesMap[7] = inet.Interface{Name: "veth-child"}

	orig := savedNamespaceBundle{
		RootNS:  rootNS,
		ChildNS: childNS,
	}

	var buf bytes.Buffer
	if _, err := state.Save(ctx, &buf, &orig); err != nil {
		t.Fatalf("state.Save: %v", err)
	}

	var restored savedNamespaceBundle
	if _, err := state.Load(ctx, bytes.NewReader(buf.Bytes()), &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer func() {
		restored.ChildNS.Destroy(ctx)
		restored.RootNS.Destroy(ctx)
	}()

	replacementRoot := inet.NewTestStack()
	restored.RootNS.RestoreRootStack(replacementRoot)
	restored.ChildNS.RestoreRootStack(replacementRoot)

	if restored.ChildNS.Stack() == nil || restored.ChildNS.Stack() == restored.RootNS.Stack() {
		t.Fatalf("restored.ChildNS.Stack() = %v, want distinct non-nil stack", restored.ChildNS.Stack())
	}
	if got := restored.ChildNS.Stack().Interfaces()[7].Name; got != "veth-child" {
		t.Fatalf("restored child interface[7].Name = %q, want %q", got, "veth-child")
	}
	grandchild := restored.ChildNS.NewNetworkNamespace(userNS)
	defer grandchild.Destroy(ctx)
	if grandchild.Stack() == nil || grandchild.Stack() == restored.ChildNS.Stack() {
		t.Fatalf("grandchild.Stack() = %v, want distinct non-nil stack", grandchild.Stack())
	}
}

func TestConcurrentTwoSandboxChildNamespaceRestoreAndDestroy(t *testing.T) {
	ctx := context.Background()
	userNS := auth.NewRootUserNamespace()

	buildSaved := func(t *testing.T, ifaceName string) []byte {
		t.Helper()
		rootTestStack := inet.NewTestStack()
		rootNS := inet.NewRootNamespace(rootTestStack, rootTestStack.RestoreNetworkNamespaceCreator(), userNS)
		defer rootNS.Destroy(ctx)

		ephemeralChild := rootNS.NewNetworkNamespace(userNS)
		ephemeralChild.Destroy(ctx)

		childNS := rootNS.NewNetworkNamespace(userNS)
		defer childNS.Destroy(ctx)
		childNS.Stack().(*inet.TestStack).InterfacesMap[9] = inet.Interface{Name: ifaceName}

		orig := savedNamespaceBundle{
			RootNS:  rootNS,
			ChildNS: childNS,
		}
		var buf bytes.Buffer
		if _, err := state.Save(ctx, &buf, &orig); err != nil {
			t.Fatalf("state.Save(%s): %v", ifaceName, err)
		}
		return buf.Bytes()
	}

	blobA := buildSaved(t, "sandbox-a-veth")
	blobB := buildSaved(t, "sandbox-b-veth")

	var restoredA, restoredB savedNamespaceBundle
	if _, err := state.Load(ctx, bytes.NewReader(blobA), &restoredA); err != nil {
		t.Fatalf("state.Load(A): %v", err)
	}
	defer restoredA.RootNS.Destroy(ctx)
	defer restoredA.ChildNS.Destroy(ctx)

	if _, err := state.Load(ctx, bytes.NewReader(blobB), &restoredB); err != nil {
		t.Fatalf("state.Load(B): %v", err)
	}
	defer restoredB.RootNS.Destroy(ctx)
	defer restoredB.ChildNS.Destroy(ctx)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		restoredA.RootNS.RestoreRootStack(inet.NewTestStack())
	}()
	go func() {
		defer wg.Done()
		restoredB.RootNS.RestoreRootStack(inet.NewTestStack())
	}()
	wg.Wait()

	if got := restoredA.ChildNS.Stack().Interfaces()[9].Name; got != "sandbox-a-veth" {
		t.Fatalf("Sandbox A child interface = %q, want sandbox-a-veth", got)
	}
	if got := restoredB.ChildNS.Stack().Interfaces()[9].Name; got != "sandbox-b-veth" {
		t.Fatalf("Sandbox B child interface = %q, want sandbox-b-veth", got)
	}
}

type trackingResumableEndpoint struct {
	resumed int
}

func (e *trackingResumableEndpoint) Resume() {
	e.resumed++
}

func TestDirectRootStackRestorePropagatesToChildNamespace(t *testing.T) {
	ctx := context.Background()
	userNS := auth.NewRootUserNamespace()

	rootStack := newTestRootNetstack(t)
	defer rootStack.Destroy()
	creator := NewStackCreator(rootStack)
	rootNS := inet.NewRootNamespace(rootStack, creator, userNS)
	defer rootNS.Destroy(ctx)

	childNS := rootNS.NewNetworkNamespace(userNS)
	defer childNS.Destroy(ctx)
	childStack := childNS.Stack().(*Stack)

	var trackEP trackingResumableEndpoint
	childStack.Stack.RegisterResumableEndpoint(&trackEP)
	rootStack.Pause()
	rootStack.Resume()
	if trackEP.resumed != 1 {
		t.Fatalf("child resumable endpoint resumed = %d after rootStack.Resume(), want 1", trackEP.resumed)
	}

	const customNICID = 2
	vethRootEP, vethChildEP := veth.NewPair(defaultMTU, veth.DefaultBacklogSize)
	defer vethRootEP.Close()
	if err := rootStack.Stack.CreateNICWithOptions(customNICID, newVethNICEndpoint(vethRootEP), stack.NICOptions{
		Name:   "veth0",
		Kind:   "veth",
		MinMTU: ethernetMinMTU,
		MaxMTU: ethernetMaxMTU,
	}); err != nil {
		t.Fatalf("CreateNICWithOptions(veth0): %s", err)
	}
	if err := rootStack.AddInterfaceAddr(ctx, customNICID, inet.InterfaceAddr{
		Family:    linux.AF_INET,
		PrefixLen: 24,
		Addr:      []byte{192, 168, 60, 1},
	}); err != nil {
		t.Fatalf("AddInterfaceAddr(192.168.60.1/24): %v", err)
	}
	if err := childStack.Stack.CreateNICWithOptions(customNICID, newVethNICEndpoint(vethChildEP), stack.NICOptions{
		Name:   "veth1",
		Kind:   "veth",
		MinMTU: ethernetMinMTU,
		MaxMTU: ethernetMaxMTU,
	}); err != nil {
		t.Fatalf("CreateNICWithOptions(veth1): %s", err)
	}
	if err := childStack.AddInterfaceAddr(ctx, customNICID, inet.InterfaceAddr{
		Family:    linux.AF_INET,
		PrefixLen: 24,
		Addr:      []byte{192, 168, 60, 2},
	}); err != nil {
		t.Fatalf("AddInterfaceAddr(192.168.60.2/24): %v", err)
	}

	const listenPort = 18081
	var listenWQ waiter.Queue
	listenEP, tcpErr := childStack.Stack.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &listenWQ)
	if tcpErr != nil {
		t.Fatalf("NewEndpoint(TCP): %s", tcpErr)
	}
	defer listenEP.Close()
	if err := listenEP.Bind(tcpip.FullAddress{
		NIC:  customNICID,
		Addr: tcpip.AddrFrom4([4]byte{192, 168, 60, 2}),
		Port: listenPort,
	}); err != nil {
		t.Fatalf("listenEP.Bind: %s", err)
	}
	if err := listenEP.Listen(16); err != nil {
		t.Fatalf("listenEP.Listen: %s", err)
	}

	orig := savedNamespaceBundle{
		RootNS:   rootNS,
		ChildNS:  childNS,
		ListenWQ: &listenWQ,
		ListenEP: listenEP,
	}

	rootStack.SetRemoveConf(true)
	rootStack.Pause()
	var buf bytes.Buffer
	_, saveErr := state.Save(ctx, &buf, &orig)
	rootStack.Resume()
	if saveErr != nil {
		t.Fatalf("state.Save: %v", saveErr)
	}

	var restored savedNamespaceBundle
	if _, err := state.Load(ctx, bytes.NewReader(buf.Bytes()), &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer func() {
		if restored.ListenEP != nil {
			restored.ListenEP.Close()
		}
		if restored.ChildNS != nil {
			restored.ChildNS.Destroy(ctx)
		}
		if restored.RootNS != nil {
			restored.RootNS.Destroy(ctx)
		}
	}()

	// Simulate Kernel.LoadFrom for Netstack sandboxes: ResetConfig and Restore
	// are called directly on restored.RootNS.Stack() without RestoreRootStack.
	s := restored.RootNS.Stack()
	s.ResetConfig()
	s.Restore()

	if got := restored.ChildNS.Stack().Interfaces()[customNICID].Name; got != "veth1" {
		t.Fatalf("restored child interface[%d].Name = %q after direct s.Restore(), want veth1", customNICID, got)
	}

	restoredRootStack := s.(*Stack)
	var clientWQ waiter.Queue
	clientEP, clientErr := restoredRootStack.Stack.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &clientWQ)
	if clientErr != nil {
		t.Fatalf("NewEndpoint(client): %s", clientErr)
	}
	defer clientEP.Close()

	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.WritableEvents)
	clientWQ.EventRegister(&waitEntry)
	defer clientWQ.EventUnregister(&waitEntry)

	acceptWaitEntry, acceptNotifyCh := waiter.NewChannelEntry(waiter.ReadableEvents)
	restored.ListenWQ.EventRegister(&acceptWaitEntry)
	defer restored.ListenWQ.EventUnregister(&acceptWaitEntry)

	connErr := clientEP.Connect(tcpip.FullAddress{
		NIC:  customNICID,
		Addr: tcpip.AddrFrom4([4]byte{192, 168, 60, 2}),
		Port: listenPort,
	})
	if _, ok := connErr.(*tcpip.ErrConnectStarted); ok {
		<-notifyCh
		connErr = nil
	}
	if connErr != nil {
		t.Fatalf("clientEP.Connect after direct s.Restore(): %s", connErr)
	}

	var acceptedEP tcpip.Endpoint
	for {
		var acceptErr tcpip.Error
		acceptedEP, _, acceptErr = restored.ListenEP.Accept(nil)
		if _, ok := acceptErr.(*tcpip.ErrWouldBlock); ok {
			<-acceptNotifyCh
			continue
		}
		if acceptErr != nil {
			t.Fatalf("restored.ListenEP.Accept after direct s.Restore(): %s", acceptErr)
		}
		break
	}
	defer acceptedEP.Close()
}

// childConnDeadlockRestoreTimeout bounds the worker's wait for Stack.Restore.
const childConnDeadlockRestoreTimeout = 45 * time.Second

// childConnDeadlockBundle is the root object for state.Save and state.Load.
// Endpoint references to waiter queues use state:"wait", so the bundle saves
// the queues explicitly to preserve their identity across restore.
type childConnDeadlockBundle struct {
	RootNS        *inet.Namespace
	ChildNS       *inet.Namespace
	RootListenWQ  *waiter.Queue
	RootListenEP  tcpip.Endpoint
	ChildListenWQ *waiter.Queue
	ChildListenEP tcpip.Endpoint
	RootClientWQ  *waiter.Queue
	RootClientEP  tcpip.Endpoint
	ChildServerWQ *waiter.Queue
	ChildServerEP tcpip.Endpoint
}

func (*childConnDeadlockBundle) StateTypeName() string {
	return "pkg/sentry/socket/netstack.childConnDeadlockBundle"
}

func (*childConnDeadlockBundle) StateFields() []string {
	return []string{
		"RootNS", "ChildNS",
		"RootListenWQ", "RootListenEP",
		"ChildListenWQ", "ChildListenEP",
		"RootClientWQ", "RootClientEP",
		"ChildServerWQ", "ChildServerEP",
	}
}

func (b *childConnDeadlockBundle) StateSave(sink state.Sink) {
	sink.Save(0, &b.RootNS)
	sink.Save(1, &b.ChildNS)
	sink.Save(2, &b.RootListenWQ)
	sink.Save(3, &b.RootListenEP)
	sink.Save(4, &b.ChildListenWQ)
	sink.Save(5, &b.ChildListenEP)
	sink.Save(6, &b.RootClientWQ)
	sink.Save(7, &b.RootClientEP)
	sink.Save(8, &b.ChildServerWQ)
	sink.Save(9, &b.ChildServerEP)
}

func (b *childConnDeadlockBundle) StateLoad(_ stdcontext.Context, src state.Source) {
	src.Load(0, &b.RootNS)
	src.Load(1, &b.ChildNS)
	src.Load(2, &b.RootListenWQ)
	src.Load(3, &b.RootListenEP)
	src.Load(4, &b.ChildListenWQ)
	src.Load(5, &b.ChildListenEP)
	src.Load(6, &b.RootClientWQ)
	src.Load(7, &b.RootClientEP)
	src.Load(8, &b.ChildServerWQ)
	src.Load(9, &b.ChildServerEP)
}

// deadlockChildEnv selects the worker. The parent sets it to "1" in the child
// and skips re-execution if it is already set.
const deadlockChildEnv = "GVX_RESTORE_DEADLOCK_CHILD"

// TestRestoreDeadlockRootListenerChildConnectedEndpoint verifies that a root
// TCP listener does not wait for a connected endpoint in a child namespace.
// The root must finish restoring its own endpoints before restoring the child.
//
// Run the restore in a child process so a deadlock cannot stall later tests.
// Any blocked Restore goroutines and pending restore barriers stay isolated in
// the child process.
func TestRestoreDeadlockRootListenerChildConnectedEndpoint(t *testing.T) {
	if os.Getenv(deadlockChildEnv) != "" {
		// Avoid recursion if the child test binary selects this test.
		return
	}

	child := exec.Command(os.Args[0], "-test.run=^TestRestoreDeadlockChildWorker$", "-test.v")
	child.Env = append(os.Environ(), deadlockChildEnv+"=1")
	var output bytes.Buffer
	child.Stdout = &output
	child.Stderr = &output

	if err := child.Start(); err != nil {
		t.Fatalf("start deadlock worker child: %v", err)
	}
	waitErr := make(chan error, 1)
	go func() {
		waitErr <- child.Wait()
	}()

	// Give the worker time to exit after reporting its restore timeout.
	// Kill it if teardown stalls past the outer deadline.
	parentTimeout := childConnDeadlockRestoreTimeout + 30*time.Second
	select {
	case err := <-waitErr:
		if err != nil {
			t.Fatalf("deadlock worker child failed: %v\n%s", err, output.String())
		}
	case <-time.After(parentTimeout):
		_ = child.Process.Kill()
		<-waitErr
		t.Fatalf("deadlock worker child did not exit within %s; killed the isolated child so the restore leak cannot affect this package process.\nchild output:\n%s", parentTimeout, output.String())
	}
}

const deadlockTestNICID = tcpip.NICID(2)

func attachVethPairForDeadlockTest(t *testing.T, ctx context.Context, rootStack, childStack *Stack) func() {
	t.Helper()
	nicID := deadlockTestNICID
	vethRootEP, vethChildEP := veth.NewPair(defaultMTU, veth.DefaultBacklogSize)
	if err := rootStack.Stack.CreateNICWithOptions(nicID, newVethNICEndpoint(vethRootEP), stack.NICOptions{
		Name:   "veth0",
		Kind:   "veth",
		MinMTU: ethernetMinMTU,
		MaxMTU: ethernetMaxMTU,
	}); err != nil {
		vethRootEP.Close()
		t.Fatalf("root CreateNICWithOptions(veth0): %s", err)
	}
	if err := rootStack.AddInterfaceAddr(ctx, int32(nicID), inet.InterfaceAddr{
		Family:    linux.AF_INET,
		PrefixLen: 24,
		Addr:      []byte{192, 168, 60, 1},
	}); err != nil {
		vethRootEP.Close()
		t.Fatalf("root AddInterfaceAddr(192.168.60.1/24): %v", err)
	}
	if err := childStack.Stack.CreateNICWithOptions(nicID, newVethNICEndpoint(vethChildEP), stack.NICOptions{
		Name:   "veth1",
		Kind:   "veth",
		MinMTU: ethernetMinMTU,
		MaxMTU: ethernetMaxMTU,
	}); err != nil {
		vethRootEP.Close()
		t.Fatalf("child CreateNICWithOptions(veth1): %s", err)
	}
	if err := childStack.AddInterfaceAddr(ctx, int32(nicID), inet.InterfaceAddr{
		Family:    linux.AF_INET,
		PrefixLen: 24,
		Addr:      []byte{192, 168, 60, 2},
	}); err != nil {
		vethRootEP.Close()
		t.Fatalf("child AddInterfaceAddr(192.168.60.2/24): %v", err)
	}
	return vethRootEP.Close
}

func listenTCPForDeadlockTest(t *testing.T, label string, s *Stack, ip [4]byte, port uint16) (*waiter.Queue, tcpip.Endpoint) {
	t.Helper()
	wq := new(waiter.Queue)
	ep, tcpErr := s.Stack.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, wq)
	if tcpErr != nil {
		t.Fatalf("%s listener NewEndpoint(TCP): %s", label, tcpErr)
	}
	if err := ep.Bind(tcpip.FullAddress{NIC: deadlockTestNICID, Addr: netip.AddrFrom4(ip), Port: port}); err != nil {
		ep.Close()
		t.Fatalf("%s listener Bind: %s", label, err)
	}
	if err := ep.Listen(16); err != nil {
		ep.Close()
		t.Fatalf("%s listener Listen: %s", label, err)
	}
	return wq, ep
}

func connectRootToChildListener(
	t *testing.T,
	rootStack *Stack,
	childListenWQ *waiter.Queue,
	childListenEP tcpip.Endpoint,
	dst tcpip.FullAddress,
) (rootClientWQ *waiter.Queue, rootClientEP tcpip.Endpoint, childServerWQ *waiter.Queue, childServerEP tcpip.Endpoint) {
	t.Helper()
	rootClientWQ = new(waiter.Queue)
	var tcpErr tcpip.Error
	rootClientEP, tcpErr = rootStack.Stack.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, rootClientWQ)
	if tcpErr != nil {
		t.Fatalf("root client NewEndpoint(TCP): %s", tcpErr)
	}

	clientEntry, clientNotify := waiter.NewChannelEntry(waiter.WritableEvents)
	rootClientWQ.EventRegister(&clientEntry)
	acceptEntry, acceptNotify := waiter.NewChannelEntry(waiter.ReadableEvents)
	childListenWQ.EventRegister(&acceptEntry)
	defer func() {
		rootClientWQ.EventUnregister(&clientEntry)
		childListenWQ.EventUnregister(&acceptEntry)
	}()

	connErr := rootClientEP.Connect(dst)
	if _, ok := connErr.(*tcpip.ErrConnectStarted); ok {
		timer := time.NewTimer(15 * time.Second)
		select {
		case <-clientNotify:
			timer.Stop()
			connErr = rootClientEP.LastError()
		case <-timer.C:
			rootClientEP.Close()
			t.Fatalf("timed out waiting for root client connect before save")
		}
	}
	if connErr != nil {
		rootClientEP.Close()
		t.Fatalf("root client Connect to child listener: %s", connErr)
	}

	childServerWQ, childServerEP = acceptDeadlockChildConn(t, childListenEP, acceptNotify, rootClientEP.Close)
	return rootClientWQ, rootClientEP, childServerWQ, childServerEP
}

func acceptDeadlockChildConn(t *testing.T, listener tcpip.Endpoint, notify <-chan struct{}, cleanup func()) (*waiter.Queue, tcpip.Endpoint) {
	t.Helper()
	acceptTimer := time.NewTimer(15 * time.Second)
	defer acceptTimer.Stop()
	for {
		ep, wq, err := listener.Accept(nil)
		if _, ok := err.(*tcpip.ErrWouldBlock); ok {
			select {
			case <-notify:
				continue
			case <-acceptTimer.C:
				cleanup()
				t.Fatalf("timed out waiting for child Accept before save")
			}
		}
		if err != nil {
			cleanup()
			t.Fatalf("child listener Accept: %s", err)
		}
		return wq, ep
	}
}

// TestRestoreDeadlockChildWorker saves and restores root and child namespaces
// joined by a veth pair. It restores a root listener and an established
// connection from a root client to an accepted endpoint in the child.
// It skips unless the parent sets deadlockChildEnv to "1".
func TestRestoreDeadlockChildWorker(t *testing.T) {
	if os.Getenv(deadlockChildEnv) != "1" {
		t.Skip("restore deadlock worker runs only when re-executed by TestRestoreDeadlockRootListenerChildConnectedEndpoint")
	}
	ctx := context.Background()
	snap := saveDeadlockTestSnapshot(t, ctx)

	var restored childConnDeadlockBundle
	if _, err := state.Load(ctx, bytes.NewReader(snap), &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}

	// Destroy the restored stacks only after Restore returns. If Restore
	// hangs, destroying those stacks can block on the same barriers. Let
	// process exit reclaim the restored stacks on timeout.
	restoreCompleted := false
	defer func() {
		if !restoreCompleted {
			return
		}
		for _, ep := range []tcpip.Endpoint{restored.RootListenEP, restored.ChildListenEP, restored.RootClientEP, restored.ChildServerEP} {
			if ep != nil {
				ep.Close()
			}
		}
		if restored.ChildNS != nil {
			restored.ChildNS.Destroy(ctx)
		}
		if restored.RootNS != nil {
			restored.RootNS.Destroy(ctx)
		}
	}()

	verifyRestoredNamespaces(t, &restored)

	s := restored.RootNS.Stack()
	done := make(chan struct{})
	go func() {
		s.ResetConfig()
		s.Restore()
		close(done)
	}()

	select {
	case <-done:
		restoreCompleted = true
	case <-time.After(childConnDeadlockRestoreTimeout):
		t.Fatalf("root stack Restore deadlocked after %s: a root listener waited on the connected restore barrier while connected endpoint(s) in the deferred child network namespace had not been restored (cross-stack WaitGroup cycle).", childConnDeadlockRestoreTimeout)
	}

	verifyRestoredTCPEndpoints(t, &restored)
}

func verifyRestoredNamespaces(t *testing.T, restored *childConnDeadlockBundle) {
	t.Helper()
	if restored.RootNS == nil || restored.RootNS.Stack() == nil {
		t.Fatal("after load: restored root namespace/stack is nil")
	}
	if restored.ChildNS == nil || restored.ChildNS.Stack() == nil {
		t.Fatal("after load: restored child namespace/stack is nil")
	}
	if restored.ChildNS.Stack() == restored.RootNS.Stack() {
		t.Fatal("after load: child namespace shares the root stack")
	}
}

func verifyRestoredTCPEndpoints(t *testing.T, restored *childConnDeadlockBundle) {
	t.Helper()
	if restored.ChildNS.Stack() == restored.RootNS.Stack() {
		t.Fatal("after restore: child namespace shares the root stack")
	}
	if restored.ChildNS.Creator() == nil {
		t.Fatal("after restore: child namespace creator is nil")
	}
	assertTCPState(t, "RootListenEP", restored.RootListenEP, tcp.StateListen)
	assertTCPState(t, "ChildListenEP", restored.ChildListenEP, tcp.StateListen)
	assertTCPState(t, "RootClientEP", restored.RootClientEP, tcp.StateEstablished)
	assertTCPState(t, "ChildServerEP", restored.ChildServerEP, tcp.StateEstablished)

	var reader bytes.Reader
	reader.Reset([]byte("ping-after-restore"))
	if _, err := restored.RootClientEP.Write(&reader, tcpip.WriteOptions{}); err != nil {
		t.Fatalf("post-restore RootClientEP.Write: %s", err)
	}
	got := readTCPPayload(t, restored.ChildServerWQ, restored.ChildServerEP, len("ping-after-restore"))
	if got != "ping-after-restore" {
		t.Fatalf("post-restore ChildServerEP read %q, want %q", got, "ping-after-restore")
	}
}

func assertTCPState(t *testing.T, name string, ep tcpip.Endpoint, want tcp.EndpointState) {
	t.Helper()
	if got := tcp.EndpointState(ep.State()); got != want {
		t.Fatalf("after restore: %s state = %v, want %v", name, got, want)
	}
}

func readTCPPayload(t *testing.T, wq *waiter.Queue, ep tcpip.Endpoint, wantLen int) string {
	t.Helper()
	we, notify := waiter.NewChannelEntry(waiter.ReadableEvents)
	wq.EventRegister(&we)
	defer wq.EventUnregister(&we)

	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	var buf bytes.Buffer
	for buf.Len() < wantLen {
		_, err := ep.Read(&buf, tcpip.ReadOptions{})
		if _, ok := err.(*tcpip.ErrWouldBlock); ok {
			select {
			case <-notify:
				continue
			case <-timer.C:
				t.Fatalf("timed out reading %d bytes (got %q)", wantLen, buf.String())
			}
		}
		if err != nil {
			t.Fatalf("post-restore Read: %s", err)
		}
	}
	return buf.String()
}

// TestConcurrentTwoSandboxTCPRestore verifies that two independent root+child
// TCP netstack snapshots can restore concurrently in the same process without
// racing on per-stack WaitGroups or async-loading barriers.
func TestConcurrentTwoSandboxTCPRestore(t *testing.T) {
	ctx := context.Background()
	snap := saveDeadlockTestSnapshot(t, ctx)

	const workers = 2
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Go(func() {
			<-start
			for range 3 {
				if err := loadRestoreAndVerifySnapshot(ctx, snap); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func saveDeadlockTestSnapshot(t *testing.T, ctx context.Context) []byte {
	t.Helper()
	userNS := auth.NewRootUserNamespace()
	rootStack := newTestRootNetstack(t)
	defer rootStack.Destroy()
	rootNS := inet.NewRootNamespace(rootStack, NewStackCreator(rootStack), userNS)
	defer rootNS.Destroy(ctx)
	childNS := rootNS.NewNetworkNamespace(userNS)
	defer childNS.Destroy(ctx)
	childStack := childNS.Stack().(*Stack)

	const (
		rootListenPort  = 18082
		childListenPort = 18081
	)
	closeVeth := attachVethPairForDeadlockTest(t, ctx, rootStack, childStack)
	defer closeVeth()

	rootListenWQ, rootListenEP := listenTCPForDeadlockTest(t, "root", rootStack, [4]byte{192, 168, 60, 1}, rootListenPort)
	defer rootListenEP.Close()
	childListenWQ, childListenEP := listenTCPForDeadlockTest(t, "child", childStack, [4]byte{192, 168, 60, 2}, childListenPort)
	defer childListenEP.Close()

	rootClientWQ, rootClientEP, childServerWQ, childServerEP := connectRootToChildListener(
		t, rootStack, childListenWQ, childListenEP,
		tcpip.FullAddress{NIC: deadlockTestNICID, Addr: netip.AddrFrom4([4]byte{192, 168, 60, 2}), Port: childListenPort},
	)
	defer rootClientEP.Close()
	defer childServerEP.Close()

	orig := childConnDeadlockBundle{
		RootNS: rootNS, ChildNS: childNS,
		RootListenWQ: rootListenWQ, RootListenEP: rootListenEP,
		ChildListenWQ: childListenWQ, ChildListenEP: childListenEP,
		RootClientWQ: rootClientWQ, RootClientEP: rootClientEP,
		ChildServerWQ: childServerWQ, ChildServerEP: childServerEP,
	}
	rootStack.SetRemoveConf(true)
	rootStack.Pause()
	var buf bytes.Buffer
	if _, err := state.Save(ctx, &buf, &orig); err != nil {
		rootStack.Resume()
		t.Fatalf("state.Save: %v", err)
	}
	rootStack.Resume()
	return buf.Bytes()
}

func loadRestoreAndVerifySnapshot(ctx context.Context, snap []byte) error {
	var restored childConnDeadlockBundle
	if _, err := state.Load(ctx, bytes.NewReader(snap), &restored); err != nil {
		return err
	}
	s := restored.RootNS.Stack()
	s.ResetConfig()
	s.Restore()
	defer func() {
		for _, ep := range []tcpip.Endpoint{restored.RootListenEP, restored.ChildListenEP, restored.RootClientEP, restored.ChildServerEP} {
			if ep != nil {
				ep.Close()
			}
		}
		restored.ChildNS.Destroy(ctx)
		restored.RootNS.Destroy(ctx)
	}()
	if tcp.EndpointState(restored.RootListenEP.State()) != tcp.StateListen {
		return errors.New("root listener not in StateListen after concurrent restore")
	}
	return nil
}
