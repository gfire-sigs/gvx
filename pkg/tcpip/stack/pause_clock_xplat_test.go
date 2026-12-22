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

package stack_test

import (
	"bytes"
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/nftables"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/waiter"
)

func waitStackSignal(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", label)
	}
}

func TestStackPauseQuiescesHostClockAndChildStacks(t *testing.T) {
	root := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer root.Destroy()

	child := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		Clock:              root.Clock(),
	})
	defer child.Destroy()

	root.SetChildStackCallbacks(child.Pause, child.Resume, child.Restore)

	var (
		inPause       atomic.Bool
		badFires      atomic.Int64
		childFired    = make(chan struct{}, 1)
		beforeSaveF   = make(chan struct{}, 1)
		repeatMu      sync.Mutex
		repeatStopped bool
		repeating     tcpip.Timer
	)
	repeatMu.Lock()
	repeating = root.Clock().AfterFunc(time.Millisecond, func() {
		if inPause.Load() {
			badFires.Add(1)
		}
		repeatMu.Lock()
		if !repeatStopped {
			repeating.Reset(time.Millisecond)
		}
		repeatMu.Unlock()
	})
	repeatMu.Unlock()
	defer func() {
		repeatMu.Lock()
		repeatStopped = true
		repeating.Stop()
		repeatMu.Unlock()
		root.Resume()
		root.Pause()
		root.Resume()
	}()

	childTimer := child.Clock().AfterFunc(25*time.Millisecond, func() {
		if inPause.Load() {
			badFires.Add(1)
		}
		select {
		case childFired <- struct{}{}:
		default:
		}
	})
	defer childTimer.Stop()

	root.Pause()
	inPause.Store(true)

	// Model Stack.beforeSave removeNICLocked scheduling AfterFunc(0, ...) during save.
	saveZero := root.Clock().AfterFunc(0, func() {
		if inPause.Load() {
			badFires.Add(1)
		}
		beforeSaveF <- struct{}{}
	})
	defer saveZero.Stop()

	time.Sleep(40 * time.Millisecond)
	if got := badFires.Load(); got != 0 {
		t.Fatalf("timer callbacks fired %d times while Stack was paused, want 0", got)
	}

	inPause.Store(false)
	root.Resume()
	// Extra Resume must be a safe no-op.
	root.Resume()

	waitStackSignal(t, beforeSaveF, "beforeSave zero-delay timer after Resume")
	waitStackSignal(t, childFired, "child stack timer after Resume")
}

// timekeeperShapedClock mimics kernel.Timekeeper, whose Resume method accepts
// a parameter so Stack.Pause and Stack.Resume must not invoke it.
type timekeeperShapedClock struct {
	tcpip.Clock
	paused atomic.Bool
}

func (c *timekeeperShapedClock) Pause()   { c.paused.Store(true) }
func (*timekeeperShapedClock) Resume(any) {}

func TestStackPauseIgnoresNonPausableClocks(t *testing.T) {
	tkStub := &timekeeperShapedClock{Clock: tcpip.NewStdClock()}
	for _, tc := range []struct {
		name  string
		clock tcpip.Clock
	}{
		{name: "stdClock", clock: tcpip.NewStdClock()},
		{name: "manualClock", clock: faketime.NewManualClock()},
		{name: "timekeeperShaped", clock: tkStub},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := stack.New(stack.Options{Clock: tc.clock})
			defer s.Destroy()
			s.Pause()
			s.Resume()
		})
	}
	if tkStub.paused.Load() {
		t.Fatal("Stack.Pause invoked Pause() on a Timekeeper-shaped clock")
	}
}

func TestStackReplaceConfigAndDestroyClockLifecycle(t *testing.T) {
	t.Run("replaceConfigPausesAdoptedClockAndModifiedIPTables", func(t *testing.T) {
		dst := stack.New(stack.Options{
			NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		})
		defer dst.Destroy()

		src := stack.New(stack.Options{
			NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		})
		defer src.Destroy()

		// ForceReplaceTable sets modified=true and starts IPTables.reaper on src.Clock().
		src.IPTables().ForceReplaceTable(stack.FilterID, stack.EmptyFilterTable(), false)
		dst.ReplaceConfig(src)

		fired := make(chan struct{}, 1)
		dst.Pause()
		defer dst.Resume()
		tm := src.Clock().AfterFunc(0, func() { fired <- struct{}{} })
		defer tm.Stop()

		quiet := time.NewTimer(30 * time.Millisecond)
		defer quiet.Stop()
		select {
		case <-fired:
			t.Fatal("adopted clock timer fired while dst Stack was paused")
		case <-quiet.C:
		}

		dst.Resume()
		waitStackSignal(t, fired, "adopted clock timer after dst.Resume")
	})

	t.Run("closeAndDestroyPausedTCPChildReleaseSharedClock", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			teardown func(*stack.Stack)
		}{
			{name: "destroy", teardown: func(s *stack.Stack) { s.Destroy() }},
			{name: "closeAndWait", teardown: func(s *stack.Stack) { s.Close(); s.Wait() }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := stack.New(stack.Options{
					NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
					TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
				})
				defer root.Destroy()
				child := stack.New(stack.Options{
					NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
					TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
					Clock:              root.Clock(),
				})

				root.Pause()
				defer root.Resume()
				child.Pause()
				// Tearing down a paused TCP child without child.Resume must not
				// deadlock Wait or leak its pause reference on root.Clock().
				tc.teardown(child)

				fired := make(chan struct{}, 1)
				tm := root.Clock().AfterFunc(0, func() { fired <- struct{}{} })
				defer tm.Stop()

				root.Resume()
				waitStackSignal(t, fired, "root timer after paused child teardown and root Resume")
			})
		}
	})
}

func TestStackResetConfigRetainsModifiedIPTablesClock(t *testing.T) {
	dst := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
	})
	defer dst.Destroy()
	src := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
	})
	defer src.Destroy()

	src.IPTables().ForceReplaceTable(stack.FilterID, stack.EmptyFilterTable(), false)
	dst.ReplaceConfig(src)
	dst.ResetConfig()

	fired := make(chan struct{}, 1)
	dst.Pause()
	defer dst.Resume()
	tm := src.Clock().AfterFunc(0, func() { fired <- struct{}{} })
	defer tm.Stop()

	quiet := time.NewTimer(30 * time.Millisecond)
	defer quiet.Stop()
	select {
	case <-fired:
		t.Fatal("modified IPTables clock fired while paused after ResetConfig")
	case <-quiet.C:
	}

	dst.Resume()
	waitStackSignal(t, fired, "modified IPTables clock after ResetConfig Resume")
}

func TestStackResetConfigNFTablesClockLifecycle(t *testing.T) {
	src := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
	})
	defer src.Destroy()
	src.SetNFTables(nftables.NewNFTables(src, src.Clock(), src.SecureRNG()))

	dst := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
	})
	defer dst.Destroy()
	dst.ReplaceConfig(src)
	dst.ResetConfig()

	assertClockPausedBy := func(holder *stack.Stack, label string) {
		t.Helper()
		fired := make(chan struct{}, 1)
		holder.Pause()
		defer holder.Resume()
		tm := src.Clock().AfterFunc(0, func() { fired <- struct{}{} })
		defer tm.Stop()
		quiet := time.NewTimer(30 * time.Millisecond)
		defer quiet.Stop()
		select {
		case <-fired:
			t.Fatalf("adopted NFTables clock fired while %s was paused", label)
		case <-quiet.C:
		}
		holder.Resume()
		waitStackSignal(t, fired, "adopted NFTables clock after "+label+" Resume")
	}

	assertClockPausedBy(dst, "dst after ResetConfig")

	// Chained ReplaceConfig must carry the adopted NFTables clock forward.
	dst2 := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
	})
	defer dst2.Destroy()
	dst2.ReplaceConfig(dst)
	dst2.ResetConfig()
	assertClockPausedBy(dst2, "dst2 after chained ReplaceConfig and ResetConfig")

	// Clearing NFTables and resetting config must drop the stale clock reference.
	dst2.SetNFTables(nil)
	dst2.ResetConfig()
	fired := make(chan struct{}, 1)
	dst2.Pause()
	defer dst2.Resume()
	tm := src.Clock().AfterFunc(0, func() { fired <- struct{}{} })
	defer tm.Stop()
	waitStackSignal(t, fired, "dropped NFTables clock while dst2 paused")
	dst2.Resume()
}

func TestStackRestoredTCPStackDestroysWithoutBlocking(t *testing.T) {
	orig := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer orig.Destroy()

	orig.SetRemoveConf(true)
	orig.Pause()
	var buf bytes.Buffer
	_, err := state.Save(context.Background(), &buf, orig)
	orig.Resume()
	if err != nil {
		t.Fatalf("state.Save: %v", err)
	}

	var restored stack.Stack
	if _, err := state.Load(context.Background(), bytes.NewReader(buf.Bytes()), &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restored.Restore()
	// Restored TCP stacks load dispatcher.paused=true; both Resume and Destroy
	// must be non-blocking without sending on processor.resumeChan.
	restored.Resume()
	restored.Destroy()
}

func setupLoopbackTCPPair(t *testing.T, s *stack.Stack) (client, server tcpip.Endpoint) {
	t.Helper()
	const nicID = tcpip.NICID(1)
	if err := s.CreateNIC(nicID, loopback.New()); err != nil {
		t.Fatalf("CreateNIC: %s", err)
	}
	loAddr := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(loAddr, 8),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})

	var lwq, cwq waiter.Queue
	listener, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &lwq)
	if err != nil {
		t.Fatalf("NewEndpoint(listener): %s", err)
	}
	t.Cleanup(listener.Close)
	if err := listener.Bind(tcpip.FullAddress{Addr: loAddr}); err != nil {
		t.Fatalf("Bind: %s", err)
	}
	if err := listener.Listen(4); err != nil {
		t.Fatalf("Listen: %s", err)
	}
	listenAddr, err := listener.GetLocalAddress()
	if err != nil {
		t.Fatalf("GetLocalAddress: %s", err)
	}

	client, err = s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &cwq)
	if err != nil {
		t.Fatalf("NewEndpoint(client): %s", err)
	}
	t.Cleanup(client.Close)

	inEntry, inCh := waiter.NewChannelEntry(waiter.EventIn)
	lwq.EventRegister(&inEntry)
	defer lwq.EventUnregister(&inEntry)

	outEntry, outCh := waiter.NewChannelEntry(waiter.EventOut)
	cwq.EventRegister(&outEntry)
	defer cwq.EventUnregister(&outEntry)

	if err := client.Connect(listenAddr); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			t.Fatalf("Connect: %s", err)
		}
	}
	waitStackSignal(t, outCh, "client TCP connect")
	waitStackSignal(t, inCh, "listener TCP accept")

	server, _, err = listener.Accept(nil)
	if err != nil {
		t.Fatalf("Accept: %s", err)
	}
	t.Cleanup(server.Close)
	return client, server
}

func TestStackPauseQuiescesActiveTCPTimersForSave(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	t.Cleanup(s.Destroy)

	client, server := setupLoopbackTCPPair(t, s)

	// Arm aggressive TCP keepalive timers on both endpoints so timers fire
	// continuously unless Stack.Pause quiesces hostClock.
	for _, ep := range []tcpip.Endpoint{client, server} {
		ep.SocketOptions().SetKeepAlive(true)
		idle := tcpip.KeepaliveIdleOption(5 * time.Millisecond)
		intvl := tcpip.KeepaliveIntervalOption(5 * time.Millisecond)
		if err := ep.SetSockOpt(&idle); err != nil {
			t.Fatalf("SetSockOpt(KeepaliveIdle): %s", err)
		}
		if err := ep.SetSockOpt(&intvl); err != nil {
			t.Fatalf("SetSockOpt(KeepaliveInterval): %s", err)
		}
	}
	time.Sleep(15 * time.Millisecond)

	s.SetRemoveConf(false)
	s.Pause()
	var buf bytes.Buffer
	_, saveErr := state.Save(context.Background(), &buf, s)
	s.Resume()
	if saveErr != nil {
		t.Fatalf("state.Save while paused: %v", saveErr)
	}

	// Verify the resumed connection still delivers data cleanly.
	var r bytes.Reader
	r.Reset([]byte("ping"))
	if _, err := client.Write(&r, tcpip.WriteOptions{}); err != nil {
		t.Fatalf("client.Write after Resume: %s", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		var out bytes.Buffer
		res, err := server.Read(&out, tcpip.ReadOptions{})
		if err == nil && res.Count == 4 && out.String() == "ping" {
			break
		}
		if err != nil {
			if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
				t.Fatalf("server.Read after Resume: %s", err)
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out reading TCP payload after Resume")
		}
		time.Sleep(2 * time.Millisecond)
	}
}
