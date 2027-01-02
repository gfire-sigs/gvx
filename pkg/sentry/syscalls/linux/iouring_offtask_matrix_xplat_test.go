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

package linux

// This file holds the off-task execution matrix. It runs fileless opcodes once
// per mode and runs other opcodes against the file kinds that the test sandbox
// can produce. Each SQE must complete exactly once with a non-negative result
// or a Linux errno. A Sentry panic
// kills the test binary, and a request that ignores cancellation fails the
// test after a bound. See docs/components/io-uring.md, Section 12.6.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sync"
)

// offTaskMode is one execution axis value of the matrix.
type offTaskMode struct {
	name string
	// sqpoll creates the ring with IORING_SETUP_SQPOLL.
	sqpoll bool
	// sqeFlags are added to every SQE of a cell.
	sqeFlags uint8
	// link puts a NOP with IOSQE_IO_LINK before every cell, so that the
	// cell runs as a linked successor.
	link bool
	// personality sets a registered personality on every SQE of a cell.
	personality bool
	// reference marks the mode that the other modes must match. It also runs
	// the direct system calls that it must match itself.
	reference bool
	// combined is not 0 for a mode that combines two others. With the race
	// detector, each shared kind runs in one of the combined modes, and
	// combined-1 is the turn of this mode.
	combined int
}

// combinedModes is the number of modes with a combined value.
const combinedModes = 3

// runBatches runs the fileless batch in every mode, then samples file kinds.
func (m offTaskMode) runBatches(kinds []offTaskKind, race bool, run func(offTaskKind)) {
	run(offTaskKind{name: "fileless"})
	for i, kind := range kinds {
		if !race || m.combined == 0 || !kind.shared || i%combinedModes == m.combined-1 {
			run(kind)
		}
	}
}

// offTaskModes lists the execution modes. "inline" is the on-task control.
var offTaskModes = []offTaskMode{
	{name: "inline", reference: true},
	{name: "async", sqeFlags: linux.IOSQE_ASYNC},
	{name: "sqpoll", sqpoll: true},
	{name: "sqpoll-async", sqpoll: true, sqeFlags: linux.IOSQE_ASYNC, combined: 1},
	{name: "link-async", link: true, sqeFlags: linux.IOSQE_ASYNC, combined: 2},
	{name: "sqpoll-link", sqpoll: true, link: true},
	{name: "personality-async", personality: true, sqeFlags: linux.IOSQE_ASYNC, combined: 3},
}

// Matrix bounds. A cell that has not completed after offTaskQuiet without
// progress is cancelled. Every request must complete within offTaskCancelBound
// after IORING_OP_ASYNC_CANCEL with IORING_ASYNC_CANCEL_ALL.
const (
	offTaskQuiet        = 5 * time.Millisecond
	offTaskBatchBound   = 10 * time.Second
	offTaskCancelBound  = 5 * time.Second
	offTaskMaxChains    = 112
	offTaskSQEntries    = 1024
	offTaskCQEntries    = 4096
	offTaskFixedFiles   = 1024
	offTaskFixedInstall = 512 // First fixed slot that FIXED_FD_INSTALL uses.
	// Each cell owns two buffer groups, so no cell consumes the input of
	// another: offTaskPbufGroup+idx holds offTaskPbufPerCell buffers for
	// READ_MULTISHOT and BUFFER_SELECT, and offTaskCellGroup+idx serves the
	// PROVIDE_BUFFERS and REMOVE_BUFFERS cells.
	offTaskPbufGroup   = 1000
	offTaskPbufPerCell = 4
	offTaskPbufSize    = 64
	offTaskCellGroup   = 2000
	offTaskCancelUD    = 0xC0FFEE00
	offTaskSetupUD     = 0xB0FF0000 // Setup SQEs use offTaskSetupUD+i.
	// offTaskUDBase marks a cell SQE. Bits 24 to 39 hold the batch, bits 8
	// to 23 the chain, and bits 0 to 7 the SQE index.
	offTaskUDBase        = uint64(1) << 40
	offTaskMissingUD     = 0xDEAD0000
	offTaskMaxLinuxErrno = 133 // EHWPOISON, the largest errno that Linux returns to user space.
)

// matrixFile is one instance of a file kind, installed in the task's
// descriptor table.
type matrixFile struct {
	fd int32
	// relPath is a child of fd for path opcodes when fd is a directory.
	relPath string
	// mutableChild allows UNLINKAT and RENAMEAT on relPath. Set it only for
	// directories that the instance owns.
	mutableChild bool
	// absPath is an absolute path of the file for GETXATTR and SETXATTR.
	absPath string
	// sockaddr is an address of the socket's family for BIND and CONNECT.
	sockaddr []byte
	// socket is the (family, type, protocol) of a socket kind for
	// IORING_OP_SOCKET.
	socket *[3]int32
}

// offTaskKind describes a batch and produces its files, if any.
type offTaskKind struct {
	name string
	// open is nil for the fileless batch.
	open func(e *offTaskEnv, task *kernel.Task) (matrixFile, error)
	// shared marks an existing path that every instance opens. Another cell
	// of the batch can change its contents.
	shared bool
	// hostBacked marks a file or a directory that only one cell of the batch
	// uses, on a filesystem with host storage.
	hostBacked bool
}

// offTaskEnv is one booted kernel, one ring, and one execution mode.
type offTaskEnv struct {
	t    *testing.T
	h    *ioUringTaskHarness
	mode offTaskMode

	ringFD    int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	sqTail    uint32
	cqHead    uint32

	slab     hostarch.Addr // offTaskMaxChains pages, registered as fixed buffer 0.
	pbufArea hostarch.Addr // offTaskPbufPerCell buffers of offTaskPbufSize bytes per cell.
	argPage  hostarch.Addr // Scratch page for setup syscalls.

	personality uint16
	keep        map[int32]bool // Descriptors that survive batch cleanup.
	batch       int
	uniq        int
	slots       map[string]int
	ops         []uint8
	stats       offTaskStats
	page        [cellStatx]byte // Scratch for offTaskCell.fill.
	pbufCells   []int           // Cells of this batch that select a provided buffer.
	cellGroups  []uint16        // Groups that PROVIDE_BUFFERS and REMOVE_BUFFERS cells own.
	fixedSlots  map[uint32]bool // Fixed slots that cells filled.
	results     offTaskResults  // Results of the cells.
	direct      offTaskResults  // Results of the direct system calls, in the inline mode.
	// dump collects "kind, chain, SQE, result" lines when
	// GVX_IOURING_MATRIX_DUMP names a directory.
	dump *strings.Builder
}

type offTaskStats struct {
	cells   int
	sqes    int
	timeout int // SQEs that needed cancellation.
}

// newOffTaskEnv boots a kernel with networking and the matrix filesystems,
// creates the ring for mode, and registers its resources.
func newOffTaskEnv(t *testing.T, mode offTaskMode) *offTaskEnv {
	t.Helper()
	h := bootIOUringTestTask(t, "iouring-offtask-"+mode.name, withIOUringTestNetwork(t))
	e := &offTaskEnv{
		t: t, h: h, mode: mode, keep: map[int32]bool{}, slots: map[string]int{},
		fixedSlots: map[uint32]bool{}, results: offTaskResults{}, direct: offTaskResults{},
	}
	h.run(t, func(task *kernel.Task) error {
		if err := ignoreMatrixSignals(task, h.scratch); err != nil {
			return err
		}
		if err := setupOffTaskFilesystems(h, task); err != nil {
			return err
		}
		// A live child keeps WAITID waiting. It must not inherit the ring. It
		// is a member of the test cgroup in every cell.
		child, err := forkWaitChild(task)
		if err != nil {
			return err
		}
		if err := mxWriteFile(task, mxCgroup+"/mx/cgroup.procs", fmt.Appendf(nil, "%d\n", child)); err != nil {
			return err
		}
		if e.argPage, err = mmapTaskAnonPages(task, 1); err != nil {
			return err
		}
		if e.slab, err = mmapTaskAnonPages(task, offTaskMaxChains); err != nil {
			return err
		}
		if e.pbufArea, err = mmapTaskAnonPages(task, uint64(offTaskMaxChains*offTaskPbufPerCell*offTaskPbufSize)/uint64(hostarch.PageSize)+1); err != nil {
			return err
		}
		flags := uint32(linux.IORING_SETUP_NO_SQARRAY | linux.IORING_SETUP_SUBMIT_ALL | linux.IORING_SETUP_CQSIZE)
		if mode.sqpoll {
			e.ringFD, e.params, e.ringsAddr, e.sqesAddr, err = setupSQPollRingForTask(task, e.argPage, offTaskSQEntries, linux.IOUringParams{
				Flags:        flags | linux.IORING_SETUP_SQPOLL,
				CqEntries:    offTaskCQEntries,
				SqThreadIdle: 20,
			})
		} else {
			e.ringFD, e.params, e.ringsAddr, e.sqesAddr, err = setupRingForTask(task, e.argPage, offTaskSQEntries, flags, offTaskCQEntries)
		}
		if err != nil {
			return fmt.Errorf("ring setup: %w", err)
		}
		e.keep[e.ringFD] = true
		if err := e.registerResources(task); err != nil {
			return err
		}
		e.ops, err = probeRegisteredOps(task, e.ringFD)
		if err != nil {
			return err
		}
		for _, fd := range task.FDTable().GetFDs(task) {
			e.keep[fd] = true
		}
		return nil
	})
	return e
}

func (e *offTaskEnv) registerResources(task *kernel.Task) error {
	var iov [16]byte
	binary.LittleEndian.PutUint64(iov[0:8], uint64(e.slab))
	binary.LittleEndian.PutUint64(iov[8:16], uint64(offTaskMaxChains*cellSize))
	if _, err := task.CopyOutBytes(e.argPage, iov[:]); err != nil {
		return err
	}
	if err := registerIOUringOp(task, e.ringFD, linux.IORING_REGISTER_BUFFERS, e.argPage, 1); err != nil {
		return fmt.Errorf("REGISTER_BUFFERS: %w", err)
	}
	if err := registerSparseFiles(task, e.ringFD, e.argPage, offTaskFixedFiles); err != nil {
		return fmt.Errorf("REGISTER_FILES2: %w", err)
	}
	if e.mode.personality {
		id, err := registerIOUringOpN(task, e.ringFD, linux.IORING_REGISTER_PERSONALITY, 0, 0)
		if err != nil {
			return fmt.Errorf("REGISTER_PERSONALITY: %w", err)
		}
		e.personality = uint16(id)
	}
	return nil
}

// updateFixedFiles sets the fixed slots from slot on to fds. A descriptor of
// -1 clears its slot.
func (e *offTaskEnv) updateFixedFiles(task *kernel.Task, slot uint32, fds []int32) error {
	fdsAddr := e.argPage + 256
	raw := make([]byte, 4*len(fds))
	for i, fd := range fds {
		hostarch.ByteOrder.PutUint32(raw[4*i:], uint32(fd))
	}
	if _, err := task.CopyOutBytes(fdsAddr, raw); err != nil {
		return err
	}
	upd := linux.IOUringFilesUpdate{Offset: slot, Fds: uint64(fdsAddr)}
	buf := make([]byte, upd.SizeBytes())
	upd.MarshalBytes(buf)
	if _, err := task.CopyOutBytes(e.argPage, buf); err != nil {
		return err
	}
	n, err := registerIOUringOpN(task, e.ringFD, linux.IORING_REGISTER_FILES_UPDATE, e.argPage, uint32(len(fds)))
	if err == nil && int(n) != len(fds) {
		err = fmt.Errorf("FILES_UPDATE updated %d of %d slots", n, len(fds))
	}
	return err
}

// clearFixedSlots empties the fixed slots that cells filled, so no cell sees
// a file that an earlier batch left there.
func (e *offTaskEnv) clearFixedSlots(task *kernel.Task) error {
	for slot := range e.fixedSlots {
		if err := e.updateFixedFiles(task, slot, []int32{-1}); err != nil {
			return fmt.Errorf("clear fixed slot %d: %w", slot, err)
		}
	}
	clear(e.fixedSlots)
	return nil
}

// probeRegisteredOps reads IORING_REGISTER_PROBE, which reports the engine's
// opcode registration table.
func probeRegisteredOps(task *kernel.Task, ringFD int32) ([]uint8, error) {
	var hdr linux.IOUringProbeHeader
	var op linux.IOUringProbeOp
	n := 256
	size := hdr.SizeBytes() + n*op.SizeBytes()
	addr, err := mmapTaskAnonPages(task, uint64(size)/uint64(hostarch.PageSize)+1)
	if err != nil {
		return nil, err
	}
	if err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PROBE, addr, uint32(n)); err != nil {
		return nil, fmt.Errorf("REGISTER_PROBE: %w", err)
	}
	buf := make([]byte, size)
	if _, err := task.CopyInBytes(addr, buf); err != nil {
		return nil, err
	}
	hdr.UnmarshalBytes(buf)
	var ops []uint8
	rest := buf[hdr.SizeBytes():]
	for i := range int(hdr.OpsLen) {
		op.UnmarshalBytes(rest[i*op.SizeBytes():])
		if op.Flags&linux.IO_URING_OP_SUPPORTED != 0 {
			ops = append(ops, op.Op)
		}
	}
	return ops, nil
}

// ignoreMatrixSignals sets SIG_IGN for signals that cells can raise against
// the task (SIGPIPE from broken streams, terminal job control, file size).
func ignoreMatrixSignals(task *kernel.Task, scratch hostarch.Addr) error {
	act := linux.SigAction{Handler: linux.SIG_IGN}
	buf := make([]byte, act.SizeBytes())
	act.MarshalBytes(buf)
	if _, err := task.CopyOutBytes(scratch, buf); err != nil {
		return err
	}
	for _, sig := range []linux.Signal{linux.SIGPIPE, linux.SIGTTOU, linux.SIGTTIN, linux.SIGXFSZ, linux.SIGIO} {
		if _, _, err := RtSigaction(task, 0, arch.SyscallArguments{
			{Value: uintptr(sig)}, {Value: uintptr(scratch)}, {Value: 0}, {Value: linux.SignalSetSize},
		}); err != nil {
			return fmt.Errorf("rt_sigaction(%d): %w", sig, err)
		}
	}
	return nil
}

// offTaskChain is one submitted SQE chain and its completion record.
type offTaskChain struct {
	label  string
	op     uint8 // Opcode under test. A chain can hold others.
	shared bool  // See offTaskKind.shared.
	opath  bool  // The file is open with O_PATH.
	sqes   []rawIOUringSQE
	want   func(res int32) error // Checks the last SQE's result, if set.
	// done counts terminal CQEs per SQE index.
	done []int
	// res holds the result per SQE index. A zero-copy send reports it in the
	// CQE with IORING_CQE_F_MORE, and sent marks that CQE. The terminal CQE
	// of such a request is the notification.
	res  []int32
	sent []bool
}

// checkCQEResult refuses a result that Linux cannot return.
func checkCQEResult(res int32) error {
	// Compare without negating res, which overflows for math.MinInt32.
	if res < -offTaskMaxLinuxErrno {
		return fmt.Errorf("res %d is not a Linux errno (kernel-internal or invalid)", res)
	}
	return nil
}

// runBatch runs either the fileless opcodes or the opcodes for a file kind,
// with a fresh file for each chain that uses one.
func (e *offTaskEnv) runBatch(t *testing.T, kind offTaskKind) {
	t.Helper()
	e.h.run(t, func(task *kernel.Task) error {
		e.batch++
		defer e.cleanupFDs(task)
		if err := e.clearFixedSlots(task); err != nil {
			return err
		}
		chains, err := e.buildChains(task, kind, e.ops, nil)
		if err != nil {
			return err
		}
		if err := e.provideBuffers(task); err != nil {
			return err
		}
		if err := e.submitAndCheck(task, kind.name, chains); err != nil || !e.mode.reference {
			return err
		}
		return e.runDirect(task, kind, len(chains))
	})
}

// buildChains appends the chains of each opcode in ops that uses this batch.
func (e *offTaskEnv) buildChains(task *kernel.Task, kind offTaskKind, ops []uint8, chains []*offTaskChain) ([]*offTaskChain, error) {
	fileless := kind.open == nil
	for _, op := range ops {
		if offTaskFilelessOps[op] != fileless {
			continue
		}
		var err error
		if chains, err = e.appendOpChains(task, kind, op, chains); err != nil {
			return nil, fmt.Errorf("mode %s kind %s: build %s: %w", e.mode.name, kind.name, offTaskOpName(op), err)
		}
	}
	return chains, nil
}

// appendOpChains appends every variant of op to chains. Each variant has its
// own cell and, when applicable, its own instance of kind.
func (e *offTaskEnv) appendOpChains(task *kernel.Task, kind offTaskKind, op uint8, chains []*offTaskChain) ([]*offTaskChain, error) {
	build, ok := offTaskBuilders[op]
	if !ok {
		return nil, errors.New("no builder in offTaskBuilders")
	}
	for v, count := 0, 1; v < count; v++ {
		idx := len(chains)
		if idx >= offTaskMaxChains {
			return nil, fmt.Errorf("the batch needs more than %d chains", offTaskMaxChains)
		}
		f := matrixFile{fd: -1}
		opath := false
		if kind.open != nil {
			var err error
			f, err = kind.open(e, task)
			if err != nil {
				return nil, fmt.Errorf("open: %w", err)
			}
			if file := task.GetFile(f.fd); file != nil {
				opath = file.StatusFlags()&linux.O_PATH != 0
				file.DecRef(task)
			}
		}
		c := &offTaskCell{env: e, task: task, idx: idx, base: e.slab + hostarch.Addr(idx*cellSize), f: f}
		if err := c.fill(); err != nil {
			return nil, err
		}
		variants, err := build(c)
		if err != nil {
			return nil, err
		}
		count = len(variants)
		chains = append(chains, &offTaskChain{
			label:  fmt.Sprintf("op=%d/%s v%d", op, offTaskOpName(op), v),
			op:     op,
			shared: kind.shared,
			opath:  opath,
			sqes:   e.applyMode(variants[v]),
			want:   c.want,
		})
	}
	return chains, nil
}

// applyMode adds the mode's flags, personality, and link head to a chain.
func (e *offTaskEnv) applyMode(chain []rawIOUringSQE) []rawIOUringSQE {
	out := make([]rawIOUringSQE, 0, len(chain)+1)
	if e.mode.link {
		head := liburingPrepNOP()
		head.flags = linux.IOSQE_IO_LINK | e.mode.sqeFlags
		out = append(out, head)
	}
	for _, s := range chain {
		s.flags |= e.mode.sqeFlags
		if e.mode.personality {
			s.personality = e.personality
		}
		out = append(out, s)
	}
	return out
}

// provideBuffers empties the buffer groups that the cells of this batch use and
// refills the groups that they consume. An earlier batch can have left buffers.
func (e *offTaskEnv) provideBuffers(task *kernel.Task) error {
	var sqes []rawIOUringSQE
	for _, idx := range e.pbufCells {
		// A hard link keeps the refill after the ENOENT of an empty group.
		g := uint16(offTaskPbufGroup + idx)
		drop := liburingPrepRemoveBuffers(1<<16-1, g)
		drop.flags = linux.IOSQE_IO_HARDLINK
		area := e.pbufArea + hostarch.Addr(idx*offTaskPbufPerCell*offTaskPbufSize)
		sqes = append(sqes, drop, liburingPrepProvideBuffers(area, offTaskPbufSize, offTaskPbufPerCell, g, 0))
	}
	for _, g := range e.cellGroups {
		sqes = append(sqes, liburingPrepRemoveBuffers(1<<16-1, g))
	}
	e.pbufCells, e.cellGroups = e.pbufCells[:0], e.cellGroups[:0]
	res, err := e.submitSetup(task, sqes)
	if err != nil {
		return err
	}
	enoent := -int32(linuxerr.ENOENT.Errno())
	for i, r := range res {
		if r < 0 && (sqes[i].opcode != linux.IORING_OP_REMOVE_BUFFERS || r != enoent) {
			return fmt.Errorf("setup SQE %d (opcode %d): errno %d", i, sqes[i].opcode, -r)
		}
	}
	return nil
}

// setupResults records the terminal CQE of each setup SQE by index.
type setupResults struct {
	res  []int32
	seen []bool
	done int
}

func newSetupResults(n int) *setupResults {
	return &setupResults{res: make([]int32, n), seen: make([]bool, n)}
}

// record accepts one CQE. A CQE outside the setup range belongs to no
// request in flight. A setup SQE posts exactly one CQE, without
// IORING_CQE_F_MORE.
func (s *setupResults) record(cqe linux.IOUringCqe) error {
	i := cqe.UserData - offTaskSetupUD
	switch {
	case cqe.UserData < offTaskSetupUD || i >= uint64(len(s.res)):
		return fmt.Errorf("unexpected CQE during setup: user_data=%#x res=%d flags=%#x", cqe.UserData, cqe.Res, cqe.Flags)
	case cqe.Flags&linux.IORING_CQE_F_MORE != 0:
		return fmt.Errorf("setup SQE %d posted a CQE with IORING_CQE_F_MORE: res=%d", i, cqe.Res)
	case s.seen[i]:
		return fmt.Errorf("setup SQE %d completed twice: res %d, then %d", i, s.res[i], cqe.Res)
	}
	s.seen[i] = true
	s.res[i] = cqe.Res
	s.done++
	return nil
}

// complete reports whether every setup SQE has completed.
func (s *setupResults) complete() bool { return s.done == len(s.res) }

// submitSetup submits setup SQEs and returns their results in order.
func (e *offTaskEnv) submitSetup(task *kernel.Task, sqes []rawIOUringSQE) ([]int32, error) {
	for i := range sqes {
		sqes[i].userData = offTaskSetupUD + uint64(i)
	}
	if err := e.push(task, sqes); err != nil {
		return nil, err
	}
	results := newSetupResults(len(sqes))
	deadline := time.Now().Add(offTaskCancelBound)
	for !results.complete() && time.Now().Before(deadline) {
		cqes, err := e.reap(task, offTaskQuiet)
		if err != nil {
			return nil, err
		}
		for _, cqe := range cqes {
			if err := results.record(cqe); err != nil {
				return nil, err
			}
		}
	}
	if !results.complete() {
		return nil, fmt.Errorf("%d of %d setup SQEs did not complete", len(sqes)-results.done, len(sqes))
	}
	return results.res, nil
}

// push writes SQEs to the SQ ring and submits them.
func (e *offTaskEnv) push(task *kernel.Task, sqes []rawIOUringSQE) error {
	for _, s := range sqes {
		slot := e.sqTail & (e.params.SqEntries - 1)
		raw := s.marshal()
		if _, err := task.CopyOutBytes(e.sqesAddr+hostarch.Addr(slot)*64, raw[:]); err != nil {
			return err
		}
		e.sqTail++
	}
	if err := putUserU32(task, e.ringsAddr+hostarch.Addr(e.params.SqOff.Tail), e.sqTail); err != nil {
		return err
	}
	if e.mode.sqpoll {
		_, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(e.ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		})
		return err
	}
	n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(e.ringFD)}, {Value: uintptr(len(sqes))},
	})
	if err != nil {
		return err
	}
	if int(n) != len(sqes) {
		return fmt.Errorf("io_uring_enter submitted %d of %d SQEs", n, len(sqes))
	}
	return nil
}

// reap waits up to d for at least one CQE and returns all available CQEs.
func (e *offTaskEnv) reap(task *kernel.Task, d time.Duration) ([]linux.IOUringCqe, error) {
	if _, err := ioUringEnterWithin(task, e.ringFD, 0, 1, 0, d); err != nil &&
		!errors.Is(err, linuxerr.ETIME) && !errors.Is(err, linuxerr.EINTR) && !linuxerr.IsRestartError(err) {
		return nil, err
	}
	tail, err := e.cqTail(task)
	if err != nil {
		return nil, err
	}
	var out []linux.IOUringCqe
	for e.cqHead != tail {
		cqe, err := getUserCQE(task, e.ringsAddr, e.params, e.cqHead)
		if err != nil {
			return nil, err
		}
		out = append(out, cqe)
		e.cqHead++
	}
	if err := putUserU32(task, e.ringsAddr+hostarch.Addr(e.params.CqOff.Head), e.cqHead); err != nil {
		return nil, err
	}
	return out, nil
}

func (e *offTaskEnv) cqTail(task *kernel.Task) (uint32, error) {
	var buf [4]byte
	if _, err := task.CopyInBytes(e.ringsAddr+hostarch.Addr(e.params.CqOff.Tail), buf[:]); err != nil {
		return 0, err
	}
	return hostarch.ByteOrder.Uint32(buf[:]), nil
}

func offTaskUD(batch, chain, sqe int) uint64 {
	return offTaskUDBase | uint64(batch&0xffff)<<24 | uint64(chain)<<8 | uint64(sqe)
}

// offTaskDeterministicOps never wait for an event, so a cell of one of them
// must complete before the batch is cancelled.
var offTaskDeterministicOps = map[uint8]bool{
	linux.IORING_OP_NOP: true, linux.IORING_OP_FILES_UPDATE: true, linux.IORING_OP_PROVIDE_BUFFERS: true,
	linux.IORING_OP_REMOVE_BUFFERS: true, linux.IORING_OP_FIXED_FD_INSTALL: true, linux.IORING_OP_CLOSE: true,
	linux.IORING_OP_FADVISE: true, linux.IORING_OP_MADVISE: true, linux.IORING_OP_ASYNC_CANCEL: true,
	linux.IORING_OP_POLL_REMOVE: true, linux.IORING_OP_TIMEOUT_REMOVE: true, linux.IORING_OP_FUTEX_WAKE: true,
	linux.IORING_OP_EPOLL_CTL: true, linux.IORING_OP_SOCKET: true, linux.IORING_OP_PIPE: true,
}

// offTaskFilelessOps use no file and no path, so their result cannot depend on
// the file kind.
var offTaskFilelessOps = map[uint8]bool{
	linux.IORING_OP_NOP: true, linux.IORING_OP_POLL_REMOVE: true, linux.IORING_OP_TIMEOUT: true,
	linux.IORING_OP_TIMEOUT_REMOVE: true, linux.IORING_OP_MADVISE: true, linux.IORING_OP_PROVIDE_BUFFERS: true,
	linux.IORING_OP_REMOVE_BUFFERS: true, linux.IORING_OP_WAITID: true, linux.IORING_OP_FUTEX_WAIT: true,
	linux.IORING_OP_FUTEX_WAKE: true, linux.IORING_OP_FUTEX_WAITV: true, linux.IORING_OP_PIPE: true,
}

// offTaskSelfEndingOps wait for an event that always arrives: their own timer, or
// the answer of the loopback stack to a CONNECT. Every SQE of such a cell must
// complete before the batch is cancelled.
var offTaskSelfEndingOps = map[uint8]bool{
	linux.IORING_OP_TIMEOUT: true, linux.IORING_OP_LINK_TIMEOUT: true, linux.IORING_OP_CONNECT: true,
}

// offTaskBatch is the completion record of one submitted batch.
type offTaskBatch struct {
	e        *offTaskEnv
	kindName string
	chains   []*offTaskChain
	pending  int // SQEs without a terminal CQE.
	problems []string
	// cancelled is set when the batch submits ASYNC_CANCEL, and cancelDone
	// when that SQE completes.
	cancelled, cancelDone bool
}

func (b *offTaskBatch) problemf(format string, args ...any) {
	b.problems = append(b.problems, fmt.Sprintf(format, args...))
}

// find returns the chain and the SQE index that ud names, or ok false when
// this batch did not submit ud.
func (b *offTaskBatch) find(ud uint64) (ch *offTaskChain, sqe int, ok bool) {
	ci, si := int(ud>>8)&0xffff, int(ud&0xff)
	if ci >= len(b.chains) || si >= len(b.chains[ci].sqes) || ud != offTaskUD(b.e.batch, ci, si) {
		return nil, 0, false
	}
	return b.chains[ci], si, true
}

func (b *offTaskBatch) record(cqes []linux.IOUringCqe) {
	for _, cqe := range cqes {
		if cqe.UserData == offTaskCancelUD && b.cancelled && !b.cancelDone {
			b.cancelDone = true
			continue
		}
		ch, si, ok := b.find(cqe.UserData)
		if !ok {
			b.problemf("unexpected CQE user_data=%#x res=%d flags=%#x", cqe.UserData, cqe.Res, cqe.Flags)
			continue
		}
		if err := checkCQEResult(cqe.Res); err != nil {
			b.problemf("%s sqe %d: %v", ch.label, si, err)
		}
		if cqe.Flags&linux.IORING_CQE_F_MORE != 0 {
			if op := ch.sqes[si].opcode; op == linux.IORING_OP_SEND_ZC || op == linux.IORING_OP_SENDMSG_ZC {
				ch.res[si], ch.sent[si] = cqe.Res, true
			}
			continue
		}
		ch.done[si]++
		if !ch.sent[si] {
			ch.res[si] = cqe.Res
		}
		if ch.done[si] == 1 {
			b.pending--
		} else {
			b.problemf("%s sqe %d: completed %d times (res %d)", ch.label, si, ch.done[si], cqe.Res)
		}
	}
}

// settle waits until the kernel has consumed every SQE, every worker is done, no
// deterministic opcode is outstanding, and no CQE arrives for two consecutive
// offTaskQuiet periods. Requests that still wait then are blocked on an event
// that the batch does not produce. The worker of offTaskWaitingOpen is never
// done, so settle requires that it waits. Every other worker must finish,
// because a wait for the server of rpcfs, for example, ends by itself.
func (b *offTaskBatch) settle(task *kernel.Task) error {
	e := b.e
	deadline := time.Now().Add(offTaskBatchBound)
	for idle := 0; b.pending > 0 && idle < 2 && time.Now().Before(deadline); {
		cqes, err := e.reap(task, offTaskQuiet)
		if err != nil {
			return err
		}
		b.record(cqes)
		// The SQPOLL goroutine can lag behind the tail, and it consumes a
		// group of SQEs before it issues them. A batch is therefore idle only
		// after every SQE is consumed and every SQE that cannot wait is done.
		head, err := getUserU32(task, e.ringsAddr+hostarch.Addr(e.params.SqOff.Head))
		if err != nil {
			return err
		}
		idle++
		stats, waiting := iouring.SandboxStats(task.Kernel()), b.waitingOpens()
		if len(cqes) != 0 || head != e.sqTail || len(b.outstandingDeterministic()) != 0 || stats.Workers != waiting || stats.InterruptibleWorkers != waiting {
			idle = 0
		}
		if b.pending > 0 && idle < 2 && !time.Now().Before(deadline) && len(b.outstandingDeterministic()) == 0 {
			b.problemf("the batch is not idle after %v: %d workers run, %d wait in an open", offTaskBatchBound, stats.Workers, waiting)
		}
	}
	return nil
}

// outstandingDeterministic describes each SQE that must complete by itself but has
// no CQE. Only the first incomplete SQE of a chain can be at fault.
func (b *offTaskBatch) outstandingDeterministic() []string {
	var out []string
	for _, ch := range b.chains {
		si := slices.Index(ch.done, 0)
		if si >= 0 && (offTaskDeterministicOps[ch.sqes[si].opcode] || offTaskSelfEndingOps[ch.op]) {
			out = append(out, fmt.Sprintf("%s sqe %d: deterministic opcode %s has no CQE after %v", ch.label, si, offTaskOpName(ch.sqes[si].opcode), offTaskBatchBound))
		}
	}
	return out
}

// cancelAll cancels the requests that still wait and requires each of them
// to finish within offTaskCancelBound.
func (b *offTaskBatch) cancelAll(task *kernel.Task) error {
	b.cancelled = true
	cancel := liburingPrepCancel64(0, linux.IORING_ASYNC_CANCEL_ANY|linux.IORING_ASYNC_CANCEL_ALL)
	cancel.userData = offTaskCancelUD
	if err := b.e.push(task, []rawIOUringSQE{cancel}); err != nil {
		return fmt.Errorf("submit cancel: %w", err)
	}
	deadline := time.Now().Add(offTaskCancelBound)
	for (b.pending > 0 || !b.cancelDone) && time.Now().Before(deadline) {
		cqes, err := b.e.reap(task, 50*time.Millisecond)
		if err != nil {
			return err
		}
		b.record(cqes)
	}
	if !b.cancelDone {
		b.problemf("ASYNC_CANCEL_ALL did not complete within %v", offTaskCancelBound)
	}
	for _, ch := range b.chains {
		for si, d := range ch.done {
			if d == 0 {
				b.problemf("%s sqe %d did not complete within %v after ASYNC_CANCEL_ALL", ch.label, si, offTaskCancelBound)
			}
		}
	}
	return nil
}

// checkResults compares the last result of each chain with its expectation
// and stores the results for the comparison between modes.
func (b *offTaskBatch) checkResults() {
	for _, ch := range b.chains {
		if last := len(ch.res) - 1; ch.want != nil && ch.done[last] != 0 {
			if err := ch.want(ch.res[last]); err != nil {
				b.problemf("%s sqe %d: %v", ch.label, last, err)
			}
		}
		b.e.results.add(b.kindName, ch, b.e.mode.link)
		if b.e.dump == nil {
			continue
		}
		for si, r := range ch.res {
			fmt.Fprintf(b.e.dump, "%s\t%s\t%d\t%d\n", b.kindName, ch.label, si, r)
		}
	}
	if err := checkLinkTimeouts(b.e.results, b.kindName); err != nil {
		b.problemf("%v", err)
	}
}

// submitAndCheck submits chains, waits for quiescence, cancels what is left,
// and checks every completion.
func (e *offTaskEnv) submitAndCheck(task *kernel.Task, kindName string, chains []*offTaskChain) error {
	var all []rawIOUringSQE
	for ci, ch := range chains {
		ch.done = make([]int, len(ch.sqes))
		ch.res = make([]int32, len(ch.sqes))
		ch.sent = make([]bool, len(ch.sqes))
		for si := range ch.sqes {
			ch.sqes[si].userData = offTaskUD(e.batch, ci, si)
		}
		all = append(all, ch.sqes...)
	}
	e.stats.cells += len(chains)
	e.stats.sqes += len(all)
	if err := e.push(task, all); err != nil {
		return fmt.Errorf("%s: submit: %w", kindName, err)
	}
	b := &offTaskBatch{e: e, kindName: kindName, chains: chains, pending: len(all)}
	if err := b.settle(task); err != nil {
		return fmt.Errorf("%s: %w", kindName, err)
	}
	b.problems = append(b.problems, b.outstandingDeterministic()...)
	if b.pending > 0 {
		e.stats.timeout += b.pending
		if err := b.cancelAll(task); err != nil {
			return fmt.Errorf("%s: %w", kindName, err)
		}
	}
	b.checkResults()
	if len(b.problems) > 0 {
		return fmt.Errorf("mode %s kind %s:\n  %s", e.mode.name, kindName, strings.Join(b.problems, "\n  "))
	}
	return nil
}

// cleanupFDs closes every descriptor that a batch created.
func (e *offTaskEnv) cleanupFDs(task *kernel.Task) {
	for _, fd := range task.FDTable().GetFDs(task) {
		if e.keep[fd] {
			continue
		}
		if f := task.FDTable().Remove(task, fd); f != nil {
			f.DecRef(task)
		}
	}
}

// filterOffTaskKinds keeps the kinds whose name matches the regular
// expression in GVX_IOURING_MATRIX_KINDS, for diagnosis of one cell.
func filterOffTaskKinds(t *testing.T, kinds []offTaskKind, expr string) []offTaskKind {
	re, err := regexp.Compile(expr)
	if err != nil {
		t.Fatalf("GVX_IOURING_MATRIX_KINDS: %v", err)
	}
	var out []offTaskKind
	for _, k := range kinds {
		if re.MatchString(k.name) {
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		t.Fatalf("GVX_IOURING_MATRIX_KINDS=%q matches no kind", expr)
	}
	return out
}

func TestIOUringOffTaskMatrixBatchSelection(t *testing.T) {
	kinds := []offTaskKind{
		pathKind("dev/full", "/dev/full", false, ""),
		pathKind("dev/null", "/dev/null", false, ""),
		pathKind("dev/zero", "/dev/zero", false, ""),
	}
	for _, tc := range []struct {
		name, filter string
		race         bool
		want         []string
		sampled      map[string][]string
	}{
		{
			name: "filtered-race-pair", filter: "^dev/(null|zero)$", race: true,
			want: []string{"dev/null", "dev/zero"},
			sampled: map[string][]string{
				"sqpoll-async":      {"dev/null"},
				"link-async":        {"dev/zero"},
				"personality-async": nil,
			},
		},
		{
			name: "filtered-race-single", filter: "^dev/null$", race: true,
			want: []string{"dev/null"},
			sampled: map[string][]string{
				"link-async":        nil,
				"personality-async": nil,
			},
		},
		{
			name: "filtered-non-race", filter: "^dev/null$",
			want: []string{"dev/null"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filtered := filterOffTaskKinds(t, kinds, tc.filter)
			for _, mode := range offTaskModes {
				var got []string
				mode.runBatches(filtered, tc.race, func(kind offTaskKind) {
					got = append(got, kind.name)
				})
				want := tc.want
				if sampled, ok := tc.sampled[mode.name]; ok {
					want = sampled
				}
				want = append([]string{"fileless"}, want...)
				if !slices.Equal(got, want) {
					t.Errorf("mode %s: batches %v, want %v", mode.name, got, want)
				}
			}
		})
	}
}

// TestIOUringOffTaskMatrixBuilderCoverage fails when the engine registers an
// opcode without an SQE builder, so the matrix cannot skip it silently.
func TestIOUringOffTaskMatrixBuilderCoverage(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-offtask-coverage")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		ops, err := probeRegisteredOps(task, ring.ringFD)
		if err != nil {
			return err
		}
		if len(ops) == 0 {
			return fmt.Errorf("REGISTER_PROBE reports no opcodes")
		}
		var missing []string
		for _, op := range ops {
			if _, ok := offTaskBuilders[op]; !ok {
				missing = append(missing, offTaskOpName(op))
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("registered opcodes without an off-task matrix builder in offTaskBuilders: %v", missing)
		}
		var stale []string
		for op := range offTaskBuilders {
			if !slices.Contains(ops, op) {
				stale = append(stale, offTaskOpName(op))
			}
		}
		sort.Strings(stale)
		if len(stale) > 0 {
			t.Logf("builders for unregistered opcodes (unused): %v", stale)
		}
		return nil
	})
}

// writeDump writes the results of e to a file in dir.
func (e *offTaskEnv) writeDump(t *testing.T, dir string) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Errorf("create matrix dump directory: %v", err)
		return
	}
	if err := os.WriteFile(filepath.Join(dir, e.mode.name+".tsv"), []byte(e.dump.String()), 0o644); err != nil {
		t.Errorf("write matrix dump: %v", err)
	}
}

// TestIOUringOffTaskMatrix runs fileless and file-dependent opcodes in each
// execution mode. It compares each mode with the inline mode, and the inline
// mode with direct system calls.
func TestIOUringOffTaskMatrix(t *testing.T) {
	t.Parallel()
	envs := make([]*offTaskEnv, len(offTaskModes))
	// The cleanup runs after the parallel subtests.
	t.Cleanup(func() {
		if !t.Failed() {
			compareOffTaskModes(t, envs, os.Getenv("GVX_IOURING_MATRIX_KINDS") == "")
		}
	})
	for i, mode := range offTaskModes {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			envs[i] = runOffTaskMode(t, mode)
		})
	}
}

// runOffTaskMode runs the whole matrix in one mode.
func runOffTaskMode(t *testing.T, mode offTaskMode) *offTaskEnv {
	start := time.Now()
	e := newOffTaskEnv(t, mode)
	if dir := os.Getenv("GVX_IOURING_MATRIX_DUMP"); dir != "" {
		e.dump = &strings.Builder{}
		defer e.writeDump(t, dir)
	}
	kinds := e.kinds(t)
	if re := os.Getenv("GVX_IOURING_MATRIX_KINDS"); re != "" {
		kinds = filterOffTaskKinds(t, kinds, re)
	}
	mode.runBatches(kinds, sync.RaceEnabled, func(kind offTaskKind) {
		e.runBatch(t, kind)
	})
	t.Logf("mode %s: %d opcodes across %d batches: %d cells, %d SQEs, %d cancelled, %v",
		mode.name, len(e.ops), e.batch, e.stats.cells, e.stats.sqes, e.stats.timeout, time.Since(start).Round(time.Millisecond))
	return e
}
