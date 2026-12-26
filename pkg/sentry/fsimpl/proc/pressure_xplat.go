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

package proc

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

const (
	// pressureMaxWriteLen is the longest trigger that a pressure file accepts.
	pressureMaxWriteLen = 32
	// pressureMinWindowUS is the shortest window of a trigger, in microseconds.
	pressureMinWindowUS = 500000
	// pressureMaxWindowUS is the longest window of a trigger, in microseconds.
	pressureMaxWindowUS = 10000000
	// pressureMaxTriggers is the number of triggers that one sandbox holds at a
	// time. The monitor evaluates each armed trigger at every tick, so a guest
	// cannot arm more than this number.
	pressureMaxTriggers = 64
)

// pressureResource describes one file of /proc/pressure.
type pressureResource struct {
	name string
	// hasFull reports whether the file has a full line. The file cpu has none.
	hasFull bool
	// memory reports whether the file shows the memory stall of the sandbox.
	// The cpu and io files always show zero.
	memory bool
}

// pressureResources lists the files of /proc/pressure.
var pressureResources = []pressureResource{
	{name: "cpu"},
	{name: "io", hasFull: true},
	{name: "memory", hasFull: true, memory: true},
}

// pressureData implements vfs.DynamicBytesSource for one pressure file. The
// memory file shows the stall that the monitor of the sandbox recorded.
type pressureData struct {
	hasFull bool
	memory  bool
}

// Generate implements vfs.DynamicBytesSource.Generate. A sandbox without a
// monitor has recorded no stall, so every value is zero.
func (d pressureData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	var meter stallMeter
	if k := kernel.KernelFromContext(ctx); d.memory && k != nil {
		if s, ok := pressureStates.Load(k); ok {
			meter = s.snapshot()
		}
	}
	writePressureLine(buf, "some", meter.some)
	if d.hasFull {
		writePressureLine(buf, "full", meter.full)
	}
	return nil
}

// writePressureLine writes one line of a pressure file. The line holds the
// three averages and the total stall in microseconds.
func writePressureLine(buf *bytes.Buffer, kind string, a stallAccount) {
	fmt.Fprintf(buf, "%s avg10=%.2f avg60=%.2f avg300=%.2f total=%d\n", kind, a.avg10, a.avg60, a.avg300, a.totalUS())
}

// pressureFile is one file of /proc/pressure. A read shows the pressure. A
// write sets a trigger on the description.
type pressureFile struct {
	kernfs.DynamicBytesFile
	hasFull bool
	memory  bool
}

// Open implements kernfs.Inode.Open. It overrides DynamicBytesFile.Open, so
// the description supports triggers and epoll.
func (f *pressureFile) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	data, err := f.Data(ctx)
	if err != nil {
		return nil, err
	}
	fd := &pressureFD{hasFull: f.hasFull, memory: f.memory}
	if err := fd.InitWithImpl(fd, rp.Mount(), d, data, f.Locks(), opts.Flags, rp.Credentials()); err != nil {
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// pressureFD is an open file of /proc/pressure. A write sets its trigger. The
// monitor of the sandbox fires the trigger and sets the event of the
// description.
//
// The implementation passes fd as the vfs.FileDescriptionImpl, so the
// overrides below take effect.
type pressureFD struct {
	kernfs.DynamicBytesFD

	hasFull bool
	memory  bool
	// mu guards watch. A write and a release of the description take it.
	mu sync.Mutex
	// watch is the trigger of the description. It is nil before a valid write
	// arms a trigger, and after the description is released.
	// +checklocks:mu
	watch *pressureWatch
	// trigger is set when a valid write arms a trigger. Later writes fail with
	// EBUSY.
	trigger atomicbitops.Bool
	// eventMu guards the trigger event sequence and registration probe count.
	eventMu sync.Mutex
	// eventSeq counts trigger firings.
	// +checklocks:eventMu
	eventSeq uint64
	// consumedSeq is the highest eventSeq already delivered to a waiter.
	// +checklocks:eventMu
	consumedSeq uint64
	// probeSeq records an eventSeq peeked during an EventRegister+Readiness
	// probe (as in epoll_ctl or poll) so EventUnregister can consume it for
	// poll(2) without dropping it before epoll_wait's ReadEvents.
	// +checklocks:eventMu
	probeSeq uint64
	// registerProbes counts EventRegister calls waiting for their immediate
	// Readiness probe.
	// +checklocks:eventMu
	registerProbes int
	// queue holds the waiters of the description.
	queue waiter.Queue
}

// Write implements vfs.FileDescriptionImpl.Write. The text of src is a
// trigger. The first valid trigger arms the monitor of the sandbox. A valid
// write that finds the sandbox full fails with ENOMEM and arms nothing. A write
// to an armed description fails with EBUSY before the text is read or parsed.
func (fd *pressureFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	creds := auth.CredentialsFromContext(ctx)
	if creds == nil || !creds.HasRootCapability(linux.CAP_SYS_RESOURCE) {
		return 0, linuxerr.EPERM
	}
	n := src.NumBytes()
	if n > pressureMaxWriteLen {
		return 0, linuxerr.EINVAL
	}
	if fd.armed() {
		return 0, linuxerr.EBUSY
	}
	text := make([]byte, n)
	if _, err := src.CopyIn(ctx, text); err != nil {
		return 0, err
	}
	spec, err := parsePressureTrigger(text, fd.hasFull)
	if err != nil {
		return 0, err
	}
	fd.mu.Lock()
	defer fd.mu.Unlock()
	// A concurrent write may arm the description between the two tests.
	if fd.watch != nil {
		return 0, linuxerr.EBUSY
	}
	s := pressureStateOf(kernel.KernelFromContext(ctx))
	w := &pressureWatch{fd: fd, owner: s, memory: fd.memory, spec: spec}
	if err := s.arm(w, time.Now()); err != nil {
		return 0, err
	}
	fd.watch = w
	fd.trigger.Store(true)
	return n, nil
}

// armed reports whether the description holds a trigger.
func (fd *pressureFD) armed() bool {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	return fd.watch != nil
}

// Readiness implements waiter.Waitable.Readiness. Reads and writes are always
// ready. Without a trigger, the priority and error events are ready. With a
// trigger, the priority event is ready once for each event of the monitor.
// A Readiness call paired immediately with EventRegister (as in epoll_ctl
// AddInterest/ModifyInterest and poll) peeks the pending event without
// consuming it so epoll_wait's ReadEvents still delivers the event; poll
// consumes the peeked event on EventUnregister before returning.
func (fd *pressureFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	ready := waiter.ReadableEvents | waiter.WritableEvents
	if !fd.trigger.Load() {
		return (ready | waiter.EventPri | waiter.EventErr) & mask
	}
	if mask&waiter.EventPri != 0 {
		fd.eventMu.Lock()
		if fd.registerProbes > 0 {
			fd.registerProbes--
			if fd.eventSeq != fd.consumedSeq {
				fd.probeSeq = fd.eventSeq
				ready |= waiter.EventPri
			}
		} else if fd.eventSeq != fd.consumedSeq {
			fd.consumedSeq = fd.eventSeq
			fd.probeSeq = 0
			ready |= waiter.EventPri
		}
		fd.eventMu.Unlock()
	}
	return ready & mask
}

// Release implements vfs.FileDescriptionImpl.Release. It removes the trigger of
// the description. The monitor stops when no trigger is left.
func (fd *pressureFD) Release(ctx context.Context) {
	fd.mu.Lock()
	if fd.watch != nil {
		fd.watch.owner.disarm(fd.watch)
		fd.watch = nil
	}
	fd.mu.Unlock()
	fd.DynamicBytesFD.Release(ctx)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *pressureFD) Epollable() bool {
	return true
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *pressureFD) EventRegister(e *waiter.Entry) error {
	fd.queue.EventRegister(e)
	if fd.trigger.Load() && e.Mask()&waiter.EventPri != 0 {
		fd.eventMu.Lock()
		fd.registerProbes++
		fd.eventMu.Unlock()
	}
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *pressureFD) EventUnregister(e *waiter.Entry) {
	fd.queue.EventUnregister(e)
	if e.Mask()&waiter.EventPri != 0 {
		fd.eventMu.Lock()
		if fd.registerProbes > 0 {
			fd.registerProbes--
		} else if fd.probeSeq != 0 {
			if fd.probeSeq > fd.consumedSeq {
				fd.consumedSeq = fd.probeSeq
			}
			fd.probeSeq = 0
		}
		fd.eventMu.Unlock()
	}
}

// parsePressureTrigger parses the text of a write to a pressure file. The form
// is "some STALL WINDOW" or, when hasFull is true, "full STALL WINDOW". STALL
// and WINDOW are decimal microseconds. One trailing newline or zero byte is
// allowed. Any other invalid text returns EINVAL.
func parsePressureTrigger(text []byte, hasFull bool) (pressureSpec, error) {
	if n := len(text); n > 0 && (text[n-1] == '\n' || text[n-1] == 0) {
		text = text[:n-1]
	}
	fields := strings.Split(string(text), " ")
	if len(fields) != 3 {
		return pressureSpec{}, linuxerr.EINVAL
	}
	var spec pressureSpec
	switch fields[0] {
	case "some":
	case "full":
		if !hasFull {
			return pressureSpec{}, linuxerr.EINVAL
		}
		spec.full = true
	default:
		return pressureSpec{}, linuxerr.EINVAL
	}
	stall, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return pressureSpec{}, linuxerr.EINVAL
	}
	window, err := strconv.ParseUint(fields[2], 10, 64)
	if err != nil {
		return pressureSpec{}, linuxerr.EINVAL
	}
	if window < pressureMinWindowUS || window > pressureMaxWindowUS {
		return pressureSpec{}, linuxerr.EINVAL
	}
	if stall < 1 || stall > window {
		return pressureSpec{}, linuxerr.EINVAL
	}
	spec.stallUS = stall
	spec.windowUS = window
	return spec, nil
}

// addPressureDir adds the memory files of an Android guest to contents: the
// directory /proc/pressure, /proc/vmstat, and /proc/zoneinfo. Only a kernel that
// runs an Android guest gets these files.
func (fs *filesystem) addPressureDir(ctx context.Context, root *auth.Credentials, k *kernel.Kernel, contents map[string]kernfs.Inode) {
	if !k.AndroidGuest() {
		return
	}
	children := make(map[string]kernfs.Inode, len(pressureResources))
	for _, r := range pressureResources {
		f := &pressureFile{hasFull: r.hasFull, memory: r.memory}
		f.DynamicBytesFile.Init(ctx, root, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), pressureData{hasFull: r.hasFull, memory: r.memory}, 0o666)
		children[r.name] = f
	}
	contents["pressure"] = fs.newStaticDir(ctx, root, children)
	contents["vmstat"] = fs.newInode(ctx, root, 0o444, &vmstatData{})
	contents["zoneinfo"] = fs.newInode(ctx, root, 0o444, &zoneinfoData{})
}
