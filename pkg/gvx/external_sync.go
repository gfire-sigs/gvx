// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package gvx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/gvx/procdeps"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/outputgate"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// ErrDurabilityLost reports that a host flush failed after a sync call of the
// guest returned on a volume with ExternalSync. The sandbox released no output
// that the guest produced after that call, and it stopped the guest.
var ErrDurabilityLost = errors.New("gvx: a volume lost a change that a sync call reported")

// ExitDurabilityLost is the exit status of a sandbox that ends with
// ErrDurabilityLost. It is EX_IOERR of sysexits.h.
const ExitDurabilityLost = 74

// ExternalSyncScope is the unit that the output gate of a sandbox with an
// ExternalSync volume uses.
type ExternalSyncScope string

const (
	// ExternalSyncScopeSandbox makes every output of the sandbox wait for
	// every sync call that returned before its host flush.
	ExternalSyncScopeSandbox ExternalSyncScope = "sandbox"

	// ExternalSyncScopeProcess makes an output of a guest process wait only
	// for the sync calls that the process depends on: its own, and those of
	// each process whose data reached it. The sandbox follows the system
	// calls of the guest to find them (package procdeps). An output that it
	// cannot give to one process waits as in the sandbox scope. Today that
	// is every output except the standard streams of the guest. A restored
	// sandbox uses the sandbox scope.
	ExternalSyncScopeProcess ExternalSyncScope = "process"
)

// stdioGateLimit is the largest amount of guest output, in bytes, that one
// host stream holds while a promise waits. A guest that writes more waits in
// its write call.
const stdioGateLimit = 1 << 20

// hasExternalSync reports whether a mount of the configuration uses
// ExternalSync.
func (c *Config) hasExternalSync() bool {
	for _, m := range c.Mounts {
		if m.ExternalSync {
			return true
		}
	}
	return false
}

// validateExternalSync rejects a configuration that uses ExternalSync together
// with a way out of the sandbox that has no output gate. An output that
// leaves through such a way can depend on a change that a power failure still
// removes.
func (c *Config) validateExternalSync() error {
	switch c.ExternalSyncScope {
	case "", ExternalSyncScopeSandbox, ExternalSyncScopeProcess:
	default:
		return fmt.Errorf("%w: unknown ExternalSyncScope %q (use %q or %q)", ErrInvalidConfig, c.ExternalSyncScope, ExternalSyncScopeSandbox, ExternalSyncScopeProcess)
	}
	if !c.hasExternalSync() {
		if c.ExternalSyncScope != "" {
			return fmt.Errorf("%w: ExternalSyncScope needs a volume mount with ExternalSync", ErrInvalidConfig)
		}
		return nil
	}
	reject := func(what string) error {
		return fmt.Errorf("%w: a volume mount with ExternalSync cannot be combined with %s, because that output has no gate yet", ErrInvalidConfig, what)
	}
	// The packets that the guest sends on eth0 pass the gate of the link in
	// every network mode. A published port connects a host socket to a guest
	// socket without eth0. The port forwarder holds what the guest sends
	// there, and a boot unix forward does the same (outputgate.NewConn), so
	// neither is in this list.
	//
	// A control or checkpoint listener is not in this list. The server sends
	// every frame after the handshake and the response to a legacy
	// checkpoint call through the gate (controlSendGate). The handshake and
	// the refusal of a bad request carry no state of the guest.
	//
	// ServeMounts is not in this list either. Each request of an rpcfs mount
	// waits at the gate (gateRPCFSClient).
	switch {
	case len(c.Extensions) > 0:
		return reject("extensions")
	case c.AllowVolumeAttach || c.AllowBindAttach:
		return reject("the attachment of a mount to the running sandbox")
	}
	// A writable host directory is not in this list: the workspace, a bind
	// mount, and a volume with the hostfs driver. Each change of the guest
	// there waits at the gate (hostChangeGate).
	return nil
}

// ungatedControlMethod reports that a control method opens a way out of the
// sandbox without an output gate. These methods change the set of mounts that
// the startup rules examined.
//
// The other methods have a gate. The frames of the connection wait at
// controlSendGate, and net.unix_forward and net.unix_accept send only
// frames. port.add publishes a port of the port forwarder, which holds what
// the guest sends. Each request of the rpcfs mount of mount.serve waits at
// gateRPCFSClient.
func ungatedControlMethod(method string) bool {
	switch method {
	case control.MethodMountAdd,
		control.MethodMountRemount,
		control.MethodMountRemove:
		return true
	}
	return false
}

// ungatedControlCapability reports that a capability admits only methods that
// ungatedControlMethod refuses. A sandbox with an ExternalSync volume does not
// offer it.
func ungatedControlCapability(capName string) bool {
	switch capName {
	case control.CapMountTmpfs,
		control.CapMountBind,
		control.CapMountBindAttach,
		control.CapMountVolumeAttach,
		control.CapMountRemount,
		control.CapMountRemove:
		return true
	}
	return false
}

// controlSendGate returns the send gate of the control server. It returns nil
// for a sandbox without an ExternalSync volume.
//
// Every frame that the server sends after the handshake waits until the
// promises of this moment are durable. The frame can carry the state of the
// guest, and the guest produced that state before the call. A frame after a
// lost change or a closed gate does not leave.
func (s *Sandbox) controlSendGate() func(context.Context) error {
	x := s.extSync
	if x == nil {
		return nil
	}
	return func(ctx context.Context) error {
		if err := x.gate.WaitNow(ctx); err != nil {
			if errors.Is(err, outputgate.ErrClosed) {
				return control.NewError(control.CodeSandboxExiting, "the sandbox closed its output gate")
			}
			if ctx.Err() != nil {
				return err
			}
			return control.NewErrorf(control.CodeInternal, "%v: %v", ErrDurabilityLost, err)
		}
		return nil
	}
}

// outputGate returns the output gate of the sandbox. It is nil for a sandbox
// without an ExternalSync volume.
func (s *Sandbox) outputGate() *outputgate.Gate {
	if s.extSync == nil {
		return nil
	}
	return &s.extSync.gate
}

// hostChangeGate returns the gate for the changes of the guest to a host
// directory of hostfs. It returns nil for a sandbox without an ExternalSync
// volume.
func (s *Sandbox) hostChangeGate() hostfs.ChangeGate {
	if s.extSync == nil {
		return nil
	}
	return hostChangeGate{g: &s.extSync.gate}
}

// hostChangeGate is the wait form of the output gate for hostfs. A host
// process can read a host directory at once, so each change of the guest
// there is an output of the sandbox.
type hostChangeGate struct {
	g *outputgate.Gate
}

// Idle implements hostfs.ChangeGate.Idle.
func (c hostChangeGate) Idle() bool {
	return c.g.Idle()
}

// Wait implements hostfs.ChangeGate.Wait. It waits for the promises of this
// moment.
//
// The close of the gate does not end the wait. The sandbox closes the gate
// before it releases its mounts, and hostfs then writes the last pages of
// its mappings. A dropped page is lost data of the guest, not a held
// message, so the page waits for the last host flush of the volume. After a
// lost change, no change reaches the host.
func (c hostChangeGate) Wait(ctx context.Context) error {
	return c.g.WaitStored(ctx)
}

// externalSync is the output gate of one sandbox that has a volume with
// ExternalSync. Each such volume is a source of the gate. The gate holds the
// output of the guest until the changes that the output can depend on are on
// stable storage.
type externalSync struct {
	gate outputgate.Gate

	// flushLinks waits until the gate of the eth0 link holds no packet.
	flushLinks func(context.Context) error

	mu      sync.Mutex
	writers []*gatedWriter
	images  []syncImage
	// sources holds the source of each volume with ExternalSync.
	sources []*outputgate.Source

	// lost holds the failure of the gate.
	lost atomic.Pointer[error]

	// tracker finds the promises that each guest process depends on. It is
	// nil in the sandbox scope.
	tracker *procdeps.Tracker
}

// syncImage describes the image file of a volume that outlives the sandbox.
type syncImage struct {
	label    string
	dev      uint64
	hasDev   bool
	writable bool
	external bool
}

// newExternalSync returns the gate of s. A failure of a volume stops the
// guest.
func newExternalSync(s *Sandbox) *externalSync {
	x := &externalSync{}
	x.flushLinks = func(ctx context.Context) error {
		return netbackend.FlushEgress(ctx, s.netStack)
	}
	x.gate.OnFailure(func(err error) {
		x.lost.Store(&err)
		s.killGuestForLostDurability()
	})
	return x
}

// trackProcesses makes the output gate follow the processes of k when the
// configuration asks for the process scope. The caller runs it before the
// first task of k starts, and it calls the returned function after the last
// task ended.
func (s *Sandbox) trackProcesses(k *kernel.Kernel) (stop func(), err error) {
	x := s.extSync
	if x == nil || s.cfg.ExternalSyncScope != ExternalSyncScopeProcess {
		return func() {}, nil
	}
	if s.cfg.TTY {
		// A terminal stops and continues processes without a system call of
		// a process, and its three streams share their modes. Neither has a
		// rule, so the sandbox keeps the sandbox scope.
		return func() {}, nil
	}
	tr := procdeps.New(&x.gate)
	if err := tr.Attach(k); err != nil {
		return nil, err
	}
	x.mu.Lock()
	x.tracker = tr
	x.mu.Unlock()
	return func() { procdeps.Detach(k) }, nil
}

// ticketFor returns the promises that an output of the task of ctx depends
// on.
func (x *externalSync) ticketFor(ctx gvcontext.Context) outputgate.Ticket {
	x.mu.Lock()
	tr := x.tracker
	x.mu.Unlock()
	if tr == nil {
		return x.gate.Ticket()
	}
	return tr.TicketFor(ctx)
}

// killGuestForLostDurability ends the guest with SIGKILL. A guest that
// continues after a lost change only produces output that the gate drops.
func (s *Sandbox) killGuestForLostDurability() {
	k, tg, err := s.activeKernelNow()
	if err != nil {
		return
	}
	s.unpauseForShutdown(k)
	_ = k.SendExternalSignalThreadGroup(tg, &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
}

// closeOutputGate closes the output gate of a sandbox with an ExternalSync
// volume. No observer waits for the output of a closed sandbox. A closed gate
// also ends the wait of each control frame, so the shutdown of the control
// server does not wait for a host flush. The unmount still flushes each
// volume. The caller does not hold s.mu.
func (s *Sandbox) closeOutputGate() {
	s.mu.Lock()
	x := s.extSync
	s.mu.Unlock()
	if x != nil {
		x.gate.Close()
	}
}

// newSource adds a volume with ExternalSync to the gate.
func (x *externalSync) newSource(label string) *outputgate.Source {
	src := x.gate.NewSource(label)
	x.mu.Lock()
	x.sources = append(x.sources, src)
	x.mu.Unlock()
	return src
}

// addImage records the image file of a volume for the device rule. Only
// Windows gives no device number. No volume defers its flush there, so the
// rule has nothing to protect.
func (x *externalSync) addImage(label string, info os.FileInfo, writable, external bool) error {
	img := syncImage{label: label, writable: writable, external: external}
	img.dev, img.hasDev = hostDeviceOf(info)
	if !img.hasDev && runtime.GOOS != "windows" {
		return fmt.Errorf("gvx: the host device of volume %s is unknown, so the device rule of ExternalSync cannot hold", label)
	}
	x.mu.Lock()
	x.images = append(x.images, img)
	x.mu.Unlock()
	return nil
}

// checkDevices enforces the device rule. A volume with ExternalSync orders
// its writes with a barrier of the host, and a barrier orders the writes of
// one host device. A guest can order a write on one volume after a sync call
// on another volume, as a database does with its log and its data. That order
// holds only when both image files are on one device. A read-only volume takes
// no write, and an ephemeral volume does not outlive the sandbox, so the rule
// leaves them out.
func (x *externalSync) checkDevices() error {
	x.mu.Lock()
	defer x.mu.Unlock()
	var first *syncImage
	for i := range x.images {
		if img := &x.images[i]; img.external && img.hasDev {
			first = img
			break
		}
	}
	if first == nil {
		return nil
	}
	for i := range x.images {
		img := &x.images[i]
		if !img.writable || !img.hasDev || img.dev == first.dev {
			continue
		}
		return fmt.Errorf("%w: volume %s and volume %s are on two host devices. A sandbox with an ExternalSync volume keeps its writable volumes on one host device, because the write order between two volumes holds only there", ErrInvalidConfig, img.label, first.label)
	}
	return nil
}

// writer returns the gated form of a host stream. Two calls with the same
// stream return the same writer, so stdout and stderr on one stream keep their
// order.
func (x *externalSync) writer(w io.Writer) io.Writer {
	if w == nil {
		return nil
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	// Two interface values with a type that has no equality cannot be
	// compared. Such a stream gets its own writer.
	if reflect.TypeOf(w).Comparable() {
		for _, g := range x.writers {
			if reflect.TypeOf(g.w).Comparable() && g.w == w {
				return g
			}
		}
	}
	g := &gatedWriter{x: x, w: w}
	g.q = outputgate.NewQueue(&x.gate, stdioGateLimit, func(p []byte) {
		// The guest got the result of this write before the gate opened, so
		// an error of the host stream has no receiver.
		_, _ = w.Write(p)
	}, nil)
	x.writers = append(x.writers, g)
	return g
}

// errClosedBeforeDurable reports that the sandbox closed while the guest ran.
// The exit status of the guest does not leave, because Close flushes the
// volumes only after it closed the gate.
var errClosedBeforeDurable = errors.New("gvx: the sandbox closed before the last changes of the guest were on stable storage")

// stop closes the gate for a run that its caller canceled. The gate drops the
// output that it holds, and a guest write that waits for space returns. A
// canceled run does not wait for a host flush, and no output leaves after Run
// returned.
func (x *externalSync) stop() {
	x.gate.Close()
}

// relayDrainTime is the longest time that a sandbox waits for its relays
// after the guest ended.
const relayDrainTime = 5 * time.Second

// drainRelays waits until the relays of published ports and of unix forwards
// gave the last bytes of the guest to their peers. A relay holds the bytes
// that it read while a promise waits, and the close of the sandbox drops
// them.
//
// The caller runs it after the first process of the guest ended. Each socket
// of the guest then closes, and each relay ends its output with that. The
// wait has a time limit, because a peer that does not read keeps its relay.
// After the limit the sandbox drops the bytes, which a relay without a gate
// also does when the sandbox closes.
func (x *externalSync) drainRelays(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, relayDrainTime)
	defer cancel()
	_ = x.gate.WaitRelays(ctx)
}

// settle waits until every output that the guest produced left the sandbox.
// The caller reports the exit status of the guest after it, so that status
// also waits for the changes that it can depend on. It returns
// ErrDurabilityLost when a volume lost a change, and nil for a canceled run
// after it dropped the held output.
func (x *externalSync) settle(ctx context.Context) error {
	// The guest is gone, so no new promise arrives. After this wait the gate
	// holds an output only until its queue sent it.
	if err := x.gate.WaitNow(ctx); err != nil {
		return x.settleError(ctx, err)
	}
	x.mu.Lock()
	writers := append([]*gatedWriter(nil), x.writers...)
	x.mu.Unlock()
	for _, g := range writers {
		if err := g.q.Flush(ctx); err != nil {
			return x.settleError(ctx, err)
		}
	}
	if x.flushLinks != nil {
		// The last packets of the guest leave before the exit status. A
		// packet that the stack sends later finds no promise and an empty
		// queue, so it leaves at once.
		if err := x.flushLinks(ctx); err != nil {
			return x.settleError(ctx, err)
		}
	}
	return nil
}

// settleError maps the error of a wait. The end of ctx is not a lost change:
// the caller reports the canceled run.
func (x *externalSync) settleError(ctx context.Context, err error) error {
	if lost := x.lost.Load(); lost != nil {
		return fmt.Errorf("%w: %w", ErrDurabilityLost, *lost)
	}
	if ctx.Err() != nil {
		x.stop()
		return nil
	}
	if errors.Is(err, outputgate.ErrClosed) {
		return errClosedBeforeDurable
	}
	// The gate failed, and its failure function did not run yet.
	return fmt.Errorf("%w: %w", ErrDurabilityLost, err)
}

// writeError returns the result of a guest write that the gate refused.
func (x *externalSync) writeError() error {
	if errors.Is(x.gate.Err(), outputgate.ErrClosed) {
		return io.ErrClosedPipe
	}
	return ErrDurabilityLost
}

// gatedWriter is a host stream behind the output gate. While no promise
// waits, a write goes to the stream at once. While a promise waits, the write
// returns after the gate took a copy, and the gate writes the copy when the
// promise is durable.
type gatedWriter struct {
	x *externalSync
	w io.Writer

	// mu makes the test of the gate and the write to the stream one step, so
	// two writes keep their order.
	mu sync.Mutex
	q  *outputgate.Queue[[]byte]
}

// Write implements io.Writer.Write. The output depends on every promise of
// the sandbox.
func (g *gatedWriter) Write(p []byte) (int, error) {
	return g.write(p, nil)
}

// WriteFor writes an output of the guest task of ctx. In the process scope
// the output waits only for the promises that the task depends on.
func (g *gatedWriter) WriteFor(ctx gvcontext.Context, p []byte) (int, error) {
	if len(p) == 0 || g.q.Idle() {
		return g.write(p, nil)
	}
	// The ticket names what the task depended on when it made the output.
	// The task can depend on more by the time the queue takes the output,
	// and that is no reason for this output to wait.
	t := g.x.ticketFor(ctx)
	return g.write(p, &t)
}

// write sends p with the ticket t, or with every promise of the sandbox when
// t is nil.
func (g *gatedWriter) write(p []byte, t *outputgate.Ticket) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.q.Idle() {
		return g.w.Write(p)
	}
	held := bytes.Clone(p)
	send := func() outputgate.SendResult {
		if t != nil {
			return g.q.SendTicket(held, len(held), *t)
		}
		return g.q.Send(held, len(held))
	}
	for {
		switch send() {
		case outputgate.Pass:
			return g.w.Write(p)
		case outputgate.Held:
			return len(p), nil
		case outputgate.Full:
			// The queue wakes this wait when it releases or drops an output.
			// A failed gate and a closed gate end it, so a canceled run and a
			// closed sandbox do not leave the guest in this call.
			if err := g.q.WaitSpace(context.Background(), len(held)); err != nil {
				return 0, g.x.writeError()
			}
		default:
			return 0, g.x.writeError()
		}
	}
}

// gatedStdio returns the host streams for the standard output and the
// standard error of the guest. A sandbox without ExternalSync uses the streams
// of the configuration.
func (s *Sandbox) gatedStdio() (stdout, stderr io.Writer) {
	if s.extSync == nil {
		return s.cfg.Stdout, s.cfg.Stderr
	}
	return s.extSync.writer(s.cfg.Stdout), s.extSync.writer(s.cfg.Stderr)
}
