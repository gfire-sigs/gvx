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

// This file compares the results of the off-task matrix. The inline mode is the
// reference of every other mode. Some opcodes run on a worker in the inline mode
// too, so the direct system call on the task is the reference of the inline mode.

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// offTaskResultKey names one SQE of a cell. sqe does not count the link head
// that a mode adds.
type offTaskResultKey struct {
	kind, label string
	sqe         int
}

// offTaskResult is the comparable result of one SQE.
type offTaskResult struct {
	op    uint8 // Opcode under test.
	opath bool  // The file is open with O_PATH.
	res   int32
}

type offTaskResults map[offTaskResultKey]offTaskResult

// offTaskFDOps return a new descriptor. Its number depends on the other cells.
var offTaskFDOps = map[uint8]bool{
	linux.IORING_OP_OPENAT: true, linux.IORING_OP_OPENAT2: true, linux.IORING_OP_ACCEPT: true,
	linux.IORING_OP_SOCKET: true, linux.IORING_OP_FIXED_FD_INSTALL: true,
}

// offTaskTransferOps return a byte count.
var offTaskTransferOps = map[uint8]bool{
	linux.IORING_OP_READV: true, linux.IORING_OP_READ: true, linux.IORING_OP_READ_FIXED: true,
	linux.IORING_OP_READV_FIXED: true, linux.IORING_OP_SPLICE: true,
}

// add stores the results of ch. It replaces each descriptor with 0. It replaces
// the byte count of a read from a shared file with 1, because the size of such a
// file can change during the run. An empty read stays different from a read that
// returns data.
func (r offTaskResults) add(kind string, ch *offTaskChain, linkHead bool) {
	res, sqes := ch.res, ch.sqes
	if linkHead {
		res, sqes = res[1:], sqes[1:]
	}
	for i, v := range res {
		op := sqes[i].opcode
		switch {
		case v > 0 && offTaskFDOps[op]:
			v = 0
		case v > 0 && ch.shared && offTaskTransferOps[op]:
			v = 1
		}
		r[offTaskResultKey{kind, ch.label, i}] = offTaskResult{op: ch.op, opath: ch.opath, res: v}
	}
}

// checkLinkTimeouts verifies the LINK_TIMEOUT cell of kind. Its head is a
// POLL_ADD for POLLIN, as in the first POLL_ADD cell. A file that is not ready
// lets the timer cancel the head. The head of any other file races with the
// timer.
func checkLinkTimeouts(r offTaskResults, kind string) error {
	poll, ok := r[offTaskResultKey{kind, "op=6/POLL_ADD v0", 0}]
	if !ok {
		return nil
	}
	canceled, etime, ealready := cqeErrno(linuxerr.ECANCELED), cqeErrno(linuxerr.ETIME), cqeErrno(linuxerr.EALREADY)
	const label = "op=15/LINK_TIMEOUT v0"
	head, timer := r[offTaskResultKey{kind, label, 0}].res, r[offTaskResultKey{kind, label, 1}].res
	switch {
	case head == canceled && timer == etime:
		return nil
	case poll.res != canceled && head == poll.res && slices.Contains([]int32{canceled, ealready, etime}, timer):
		// The head completed first. EALREADY: the timer found it running
		// (Linux io_try_cancel). ETIME: the cancellation marked a poll that
		// was already completing (Linux io_poll_check_events).
		return nil
	}
	return fmt.Errorf("%s: head res %d, timer res %d with POLL_ADD res %d", label, head, timer, poll.res)
}

// offTaskDifference names cells whose result may differ from the reference.
type offTaskDifference struct {
	reason string
	modes  []string // Empty for every mode.
	ops    []uint8
	kinds  string  // Anchored regular expression. Empty for every kind.
	opath  bool    // Only files that are open with O_PATH.
	ref    []int32 // Allowed reference results. Empty for every result.
	got    []int32 // Allowed results. Empty for every result.
	// race marks cells that another check covers. They can also be equal.
	race bool
}

func (d *offTaskDifference) matches(mode string, key offTaskResultKey, ref, got offTaskResult) bool {
	oneOf := func(list []int32, res int32) bool { return len(list) == 0 || slices.Contains(list, res) }
	return slices.Contains(d.ops, got.op) && (len(d.modes) == 0 || slices.Contains(d.modes, mode)) &&
		(!d.opath || got.opath) && oneOf(d.ref, ref.res) && oneOf(d.got, got.res) &&
		(d.kinds == "" || regexp.MustCompile("^(?:"+d.kinds+")$").MatchString(key.kind))
}

// offTaskModeDifferences lists the cells whose result in a mode may differ from
// the inline mode.
var offTaskModeDifferences = []offTaskDifference{
	{
		reason: "The timer of 1 ms races with the head. checkLinkTimeouts covers these cells.",
		ops:    []uint8{linux.IORING_OP_LINK_TIMEOUT},
		race:   true,
	},
	{
		reason: "Linux io_install_fixed_fd_prep refuses REQ_F_CREDS.",
		modes:  []string{"personality-async"},
		ops:    []uint8{linux.IORING_OP_FIXED_FD_INSTALL},
		ref:    []int32{0, cqeErrno(linuxerr.EBADF)},
		got:    []int32{cqeErrno(linuxerr.EPERM)},
	},
	{
		reason: "Linux __io_msg_ring_prep refuses a personality.",
		modes:  []string{"personality-async"},
		ops:    []uint8{linux.IORING_OP_MSG_RING},
		ref:    []int32{0, cqeErrno(linuxerr.EBADF), cqeErrno(linuxerr.EBADFD)},
		got:    []int32{cqeErrno(linuxerr.EINVAL)},
	},
	{
		reason: "Linux io_wq_submit_work arms a poll before the first read of a multishot request. The write end of a pipe never reports POLLIN.",
		modes:  []string{"async", "sqpoll-async", "link-async", "personality-async"},
		ops:    []uint8{linux.IORING_OP_READ_MULTISHOT},
		kinds:  "pipe-write",
		ref:    []int32{cqeErrno(linuxerr.EBADF)},
		got:    []int32{cqeErrno(linuxerr.ECANCELED)},
	},
}

// offTaskDirectDifferences lists the cells whose result in the inline mode may
// differ from the direct system call.
var offTaskDirectDifferences = []offTaskDifference{
	{
		reason: "The binder devices need the task (io-uring.md, Section 11.7).",
		ops:    []uint8{linux.IORING_OP_OPENAT, linux.IORING_OP_OPENAT2},
		kinds:  "binder(/(binder|hwbinder|vndbinder))?",
		ref:    []int32{0},
		got:    []int32{cqeErrno(linuxerr.ESRCH)},
	},
	{
		reason: "The engine refuses a ring for opcodes without OpCapAllowRingFD (io-uring.md, Section 11.7).",
		ops: []uint8{
			linux.IORING_OP_SYNC_FILE_RANGE, linux.IORING_OP_FALLOCATE, linux.IORING_OP_FADVISE, linux.IORING_OP_SHUTDOWN,
			linux.IORING_OP_FSETXATTR, linux.IORING_OP_FGETXATTR, linux.IORING_OP_BIND, linux.IORING_OP_LISTEN,
		},
		kinds: "io_uring",
		got:   []int32{cqeErrno(linuxerr.EINVAL)},
	},
	{
		reason: "Linux io_close refuses a ring. close(2) does not.",
		ops:    []uint8{linux.IORING_OP_CLOSE},
		kinds:  "io_uring",
		ref:    []int32{0},
		got:    []int32{cqeErrno(linuxerr.EBADF)},
	},
	{
		reason: "Linux refuses an O_PATH file with EBADF in both cases. These system calls of gVisor do not.",
		ops: []uint8{
			linux.IORING_OP_SYNC_FILE_RANGE, linux.IORING_OP_EPOLL_CTL, linux.IORING_OP_SHUTDOWN, linux.IORING_OP_BIND, linux.IORING_OP_LISTEN,
		},
		opath: true,
		ref:   []int32{0, cqeErrno(linuxerr.EPERM), cqeErrno(linuxerr.ENOTSOCK)},
		got:   []int32{cqeErrno(linuxerr.EBADF)},
	},
	{
		reason: "Linux refuses files other than regular files, block devices, and directories with ESPIPE in both cases. sync_file_range(2) of gVisor does not.",
		ops:    []uint8{linux.IORING_OP_SYNC_FILE_RANGE},
		kinds: `binder/.*|dev/(ashmem|dma_heap/system|full|fuse|hw_random|kmsg|loop-control|net/tun|null|pts/ptmx|random|uinput|urandom|zero)|` +
			`epoll-.*|eventfd.*|fifo-.*|fsopen|inotify|pidfd|pipe-.*|proc/gvisor/checkpoint|pty-.*|signalfd|timerfd|socket\(.*|(tcp|udp|unix).*`,
		ref: []int32{0},
		got: []int32{cqeErrno(linuxerr.ESPIPE)},
	},
}

// offTaskComparison compares results with a reference. used marks the entries of
// allowed that matched a cell.
type offTaskComparison struct {
	allowed []offTaskDifference
	used    []bool
}

func newOffTaskComparison(allowed []offTaskDifference) *offTaskComparison {
	return &offTaskComparison{allowed: allowed, used: make([]bool, len(allowed))}
}

// compare returns a description of each result in got that differs from ref
// without an entry in the allowed list, and the number of allowed differences.
func (c *offTaskComparison) compare(mode string, ref, got offTaskResults) (problems []string, allowed int) {
	for key, g := range got {
		want, ok := ref[key]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s %s sqe %d: no reference result", key.kind, key.label, key.sqe))
			continue
		}
		if want.res == g.res {
			continue
		}
		i := slices.IndexFunc(c.allowed, func(d offTaskDifference) bool { return d.matches(mode, key, want, g) })
		if i < 0 {
			problems = append(problems, fmt.Sprintf("%s %s sqe %d: res %d, reference %d", key.kind, key.label, key.sqe, g.res, want.res))
			continue
		}
		c.used[i] = true
		allowed++
	}
	slices.Sort(problems)
	return problems, allowed
}

// unused returns the reason of each entry that matched no cell.
func (c *offTaskComparison) unused() []string {
	var out []string
	for i, d := range c.allowed {
		if !c.used[i] && !d.race {
			out = append(out, d.reason)
		}
	}
	return out
}

// compareOffTaskModes compares every mode with the reference mode, and the
// reference mode with the direct system calls. With all set, the matrix ran every
// kind, so each allowed difference must exist. An entry of envs is nil when the
// -run flag excludes its mode.
func compareOffTaskModes(t *testing.T, envs []*offTaskEnv, all bool) {
	ran := slices.DeleteFunc(slices.Clone(envs), func(e *offTaskEnv) bool { return e == nil })
	all = all && len(ran) == len(envs)
	i := slices.IndexFunc(ran, func(e *offTaskEnv) bool { return e.mode.reference })
	if i < 0 {
		t.Log("no comparison: the inline mode did not run")
		return
	}
	ref := ran[i]
	modes, direct := newOffTaskComparison(offTaskModeDifferences), newOffTaskComparison(offTaskDirectDifferences)
	report := func(c *offTaskComparison, mode, refName string, refResults, got offTaskResults) {
		problems, allowed := c.compare(mode, refResults, got)
		t.Logf("mode %s: %d results compared with %s, %d allowed differences", mode, len(got), refName, allowed)
		if len(problems) > 0 {
			t.Errorf("mode %s: %d results differ from %s:\n  %s", mode, len(problems), refName, strings.Join(problems, "\n  "))
		}
	}
	for _, e := range ran {
		if e != ref {
			report(modes, e.mode.name, "mode "+ref.mode.name, ref.results, e.results)
		}
	}
	inline := offTaskResults{}
	for key := range ref.direct {
		inline[key] = ref.results[key]
	}
	report(direct, ref.mode.name, "the system calls", ref.direct, inline)
	if unused := slices.Concat(modes.unused(), direct.unused()); all && len(unused) > 0 {
		t.Errorf("allowed differences that no cell shows:\n  %s", strings.Join(unused, "\n  "))
	}
}

type offTaskSyscall func(*kernel.Task, uintptr, arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error)

// directCall returns the system call that is equivalent to s, with its
// arguments, or a nil function when the opcode has none here.
func directCall(s rawIOUringSQE) (offTaskSyscall, []uintptr) {
	fd, addr, off, length, flags := uintptr(s.fd), uintptr(s.addr), uintptr(s.off), uintptr(s.length), uintptr(s.opFlags)
	switch s.opcode {
	case linux.IORING_OP_OPENAT:
		// The terminal must not become the controlling terminal, because
		// later cells open /dev/tty.
		return Openat, []uintptr{fd, addr, flags | linux.O_NOCTTY, length}
	case linux.IORING_OP_OPENAT2:
		return Openat2, []uintptr{fd, addr, off, length}
	case linux.IORING_OP_STATX:
		return Statx, []uintptr{fd, addr, flags, length, off}
	case linux.IORING_OP_RENAMEAT:
		return Renameat2, []uintptr{fd, addr, length, off, flags}
	case linux.IORING_OP_UNLINKAT:
		return Unlinkat, []uintptr{fd, addr, flags}
	case linux.IORING_OP_MKDIRAT:
		return Mkdirat, []uintptr{fd, addr, length}
	case linux.IORING_OP_SYMLINKAT:
		return Symlinkat, []uintptr{addr, fd, off}
	case linux.IORING_OP_LINKAT:
		return Linkat, []uintptr{fd, addr, length, off, flags}
	case linux.IORING_OP_FSETXATTR:
		return Fsetxattr, []uintptr{fd, addr, off, length, flags}
	case linux.IORING_OP_SETXATTR:
		return SetXattr, []uintptr{uintptr(s.addr3), addr, off, length, flags}
	case linux.IORING_OP_FGETXATTR:
		return Fgetxattr, []uintptr{fd, addr, off, length}
	case linux.IORING_OP_GETXATTR:
		return GetXattr, []uintptr{uintptr(s.addr3), addr, off, length}
	default:
		return directFileCall(s)
	}
}

// directFileCall is directCall for the opcodes that take no path.
func directFileCall(s rawIOUringSQE) (offTaskSyscall, []uintptr) {
	fd, addr, off, length, flags := uintptr(s.fd), uintptr(s.addr), uintptr(s.off), uintptr(s.length), uintptr(s.opFlags)
	switch s.opcode {
	case linux.IORING_OP_FSYNC:
		if s.opFlags&linux.IORING_FSYNC_DATASYNC != 0 {
			return Fdatasync, []uintptr{fd}
		}
		return Fsync, []uintptr{fd}
	case linux.IORING_OP_SYNC_FILE_RANGE:
		return SyncFileRange, []uintptr{fd, off, length, flags}
	case linux.IORING_OP_FALLOCATE:
		return Fallocate, []uintptr{fd, length, off, addr}
	case linux.IORING_OP_FTRUNCATE:
		return Ftruncate, []uintptr{fd, off}
	case linux.IORING_OP_FADVISE:
		return Fadvise64, []uintptr{fd, off, length, flags}
	case linux.IORING_OP_EPOLL_CTL:
		return EpollCtl, []uintptr{fd, length, off, addr}
	case linux.IORING_OP_SHUTDOWN:
		return Shutdown, []uintptr{fd, length}
	case linux.IORING_OP_BIND:
		return Bind, []uintptr{fd, addr, off}
	case linux.IORING_OP_LISTEN:
		return Listen, []uintptr{fd, length}
	case linux.IORING_OP_CLOSE:
		return Close, []uintptr{fd}
	default:
		return directTransferCall(s)
	}
}

// directTransferCall is directCall for the opcodes that transfer data. An offset
// of -1 selects the file position.
func directTransferCall(s rawIOUringSQE) (offTaskSyscall, []uintptr) {
	args := []uintptr{uintptr(s.fd), uintptr(s.addr), uintptr(s.length)}
	atPosition := s.off == ^uint64(0)
	switch s.opcode {
	case linux.IORING_OP_READ, linux.IORING_OP_READ_FIXED:
		if atPosition {
			return Read, args
		}
		return Pread64, append(args, uintptr(s.off))
	case linux.IORING_OP_WRITE, linux.IORING_OP_WRITE_FIXED:
		if atPosition {
			return Write, args
		}
		return Pwrite64, append(args, uintptr(s.off))
	case linux.IORING_OP_READV, linux.IORING_OP_READV_FIXED:
		return Readv, args
	case linux.IORING_OP_WRITEV, linux.IORING_OP_WRITEV_FIXED:
		return Writev, args
	default:
		return nil, nil
	}
}

// offTaskDirectTransferOps have a direct call on the host-backed kinds only. A
// call on another kind can block the task or change a file that other cells use.
var offTaskDirectTransferOps = map[uint8]bool{
	linux.IORING_OP_READ: true, linux.IORING_OP_READ_FIXED: true, linux.IORING_OP_READV: true, linux.IORING_OP_READV_FIXED: true,
	linux.IORING_OP_WRITE: true, linux.IORING_OP_WRITE_FIXED: true, linux.IORING_OP_WRITEV: true, linux.IORING_OP_WRITEV_FIXED: true,
}

// offTaskWaitingOpen opens a FIFO that has no writer. The open waits, and a
// signal ends it with EINTR. The cancellation of the request does the same. A
// direct call would block the task.
var offTaskWaitingOpen = offTaskResultKey{kind: "fifo-rdonly-nonblock", label: "op=18/OPENAT v2"}

// waitingOpens returns the number of outstanding offTaskWaitingOpen cells.
func (b *offTaskBatch) waitingOpens() int {
	n := 0
	for _, ch := range b.chains {
		if (offTaskResultKey{b.kindName, ch.label, 0}) == offTaskWaitingOpen && slices.Contains(ch.done, 0) {
			n++
		}
	}
	return n
}

// runDirect runs the direct system calls for kind on the task. Each of them has
// its own cell, after the first used cells.
func (e *offTaskEnv) runDirect(task *kernel.Task, kind offTaskKind, used int) error {
	var ops []uint8
	for _, op := range e.ops {
		if fn, _ := directCall(rawIOUringSQE{opcode: op}); fn != nil && (kind.hostBacked || !offTaskDirectTransferOps[op]) {
			ops = append(ops, op)
		}
	}
	chains, err := e.buildChains(task, kind, ops, make([]*offTaskChain, used))
	if err != nil {
		return err
	}
	for _, ch := range chains[used:] {
		ret := cqeErrno(linuxerr.EINTR)
		if (offTaskResultKey{kind.name, ch.label, 0}) != offTaskWaitingOpen {
			fn, args := directCall(ch.sqes[0])
			var err error
			if ret, err = sysFD(fn, task, args...); err != nil {
				ret = cqeErrno(err)
			}
		}
		ch.res = []int32{ret}
		e.direct.add(kind.name, ch, false)
	}
	return nil
}
