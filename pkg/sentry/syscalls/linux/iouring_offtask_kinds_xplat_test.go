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

// This file produces the file-kind axis of the off-task matrix. Socket kinds
// come from probing socket(2) over every address family, type, and candidate
// protocol, so a new provider appears without an edit here. Directory
// entries of /proc, /sys, /dev, and cgroup2 come from reading the mounted
// directories. The remaining kinds (anonymous files, connected sockets, and
// overlay files) form the manual list in offTaskStaticKinds.

import (
	"encoding/binary"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"

	// Register every socket family and netlink protocol that a gvx sandbox
	// registers, so that the socket probe finds them.
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/genetlink"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/netfilter"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/route"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/uevent"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/unix"
)

// Mount points of the matrix filesystems.
const (
	mxTmp    = "/mx/tmp"
	mxCgroup = "/mx/cgroup"
	mxOvl    = "/mx/ovl"
	mxBPF    = "/mx/bpf"
	// mxOvlFiles is the number of lower files of the overlay mount. Each
	// cell of a batch opens its own file.
	mxOvlFiles = offTaskMaxChains
)

func mxPathOp(task *kernel.Task, path string) (*vfs.PathOperation, func()) {
	root := task.FSContext().RootDirectory()
	return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}, func() { root.DecRef(task) }
}

func mxMkdirAll(task *kernel.Task, path string) error {
	cur := ""
	for part := range strings.SplitSeq(strings.Trim(path, "/"), "/") {
		cur += "/" + part
		pop, done := mxPathOp(task, cur)
		err := task.Kernel().VFS().MkdirAt(task, task.Credentials(), pop, &vfs.MkdirOptions{Mode: 0o755})
		done()
		if err != nil && !strings.Contains(err.Error(), "exists") {
			return fmt.Errorf("mkdir %s: %w", cur, err)
		}
	}
	return nil
}

func mxMount(task *kernel.Task, fstype, target string, opts *vfs.MountOptions) error {
	if err := mxMkdirAll(task, target); err != nil {
		return err
	}
	pop, done := mxPathOp(task, target)
	defer done()
	if opts == nil {
		opts = &vfs.MountOptions{}
	}
	if _, err := task.Kernel().VFS().MountAt(task, task.Credentials(), fstype, pop, fstype, opts); err != nil {
		return fmt.Errorf("mount %s at %s: %w", fstype, target, err)
	}
	return nil
}

// mxOpen opens path on the task and installs the file in its table.
func mxOpen(task *kernel.Task, path string, flags uint32, mode linux.FileMode) (int32, error) {
	pop, done := mxPathOp(task, path)
	defer done()
	f, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{Flags: flags, Mode: mode})
	if err != nil {
		return -1, err
	}
	defer f.DecRef(task)
	return task.NewFDFrom(0, f, kernel.FDFlags{})
}

// mxOpenAny opens path with the widest access that the file grants: O_RDWR,
// then O_RDONLY, then O_WRONLY, then O_PATH.
func mxOpenAny(task *kernel.Task, path string, dir bool) (int32, error) {
	tries := []uint32{linux.O_RDWR, linux.O_RDONLY, linux.O_WRONLY, linux.O_PATH}
	if dir {
		tries = []uint32{linux.O_RDONLY | linux.O_DIRECTORY, linux.O_PATH}
	}
	var lastErr error
	for _, fl := range tries {
		fd, err := mxOpen(task, path, fl|linux.O_NONBLOCK|linux.O_NOCTTY, 0)
		if err == nil {
			return fd, nil
		}
		lastErr = err
	}
	return -1, lastErr
}

func mxWriteFile(task *kernel.Task, path string, data []byte) error {
	fd, err := mxOpen(task, path, linux.O_RDWR|linux.O_CREAT|linux.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	f := task.FDTable().Remove(task, fd)
	defer f.DecRef(task)
	_, err = f.Write(task, usermem.BytesIOSequence(data), vfs.WriteOptions{})
	return err
}

// mxEntry is one directory entry.
type mxEntry struct {
	name string
	typ  uint8
}

func mxListDir(task *kernel.Task, path string) ([]mxEntry, error) {
	pop, done := mxPathOp(task, path)
	defer done()
	f, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		return nil, err
	}
	defer f.DecRef(task)
	var out []mxEntry
	err = f.IterDirents(task, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		if d.Name != "." && d.Name != ".." {
			out = append(out, mxEntry{name: d.Name, typ: d.Type})
		}
		return nil
	}))
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, err
}

// counter gives instances unique names within one environment.
func (e *offTaskEnv) next() int {
	e.uniq++
	return e.uniq
}

// putString writes s to the start of the scratch page.
func (e *offTaskEnv) putString(task *kernel.Task, s string) (hostarch.Addr, error) {
	_, err := task.CopyOutBytes(e.argPage, append([]byte(s), 0))
	return e.argPage, err
}

func fdOnly(fd int32, err error) (matrixFile, error) { return matrixFile{fd: fd}, err }

// offTaskStaticKinds is the manual part of the kind axis: files that no
// registry enumerates.
func offTaskStaticKinds() []offTaskKind {
	sockTriple := func(f int32, t linux.SockType) *[3]int32 { return &[3]int32{f, int32(t), 0} }
	return []offTaskKind{
		{name: "tmpfs-regular", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/r%d", mxTmp, e.next())
			if err := mxWriteFile(task, p, []byte("regular data\n")); err != nil {
				return matrixFile{}, err
			}
			fd, err := mxOpen(task, p, linux.O_RDWR, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{name: "tmpfs-dir", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/d%d", mxTmp, e.next())
			if err := mxMkdirAll(task, p); err != nil {
				return matrixFile{}, err
			}
			if err := mxWriteFile(task, p+"/x", []byte("x\n")); err != nil {
				return matrixFile{}, err
			}
			fd, err := mxOpen(task, p, linux.O_RDONLY|linux.O_DIRECTORY, 0)
			return matrixFile{fd: fd, relPath: "x", mutableChild: true, absPath: p}, err
		}},
		{name: "tmpfs-opath", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/o%d", mxTmp, e.next())
			if err := mxWriteFile(task, p, []byte("opath\n")); err != nil {
				return matrixFile{}, err
			}
			fd, err := mxOpen(task, p, linux.O_PATH, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{name: "tmpfs-symlink-opath", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/l%d", mxTmp, e.next())
			pop, done := mxPathOp(task, p)
			err := task.Kernel().VFS().SymlinkAt(task, task.Credentials(), pop, "/proc/self/mem")
			done()
			if err != nil {
				return matrixFile{}, err
			}
			fd, err := mxOpen(task, p, linux.O_PATH|linux.O_NOFOLLOW, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{name: "fifo-rdwr", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/f%d", mxTmp, e.next())
			if err := makeTmpfsFIFO(task, p); err != nil {
				return matrixFile{}, err
			}
			fd, err := mxOpen(task, p, linux.O_RDWR, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{name: "fifo-rdonly-nonblock", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/f%d", mxTmp, e.next())
			if err := makeTmpfsFIFO(task, p); err != nil {
				return matrixFile{}, err
			}
			fd, err := mxOpen(task, p, linux.O_RDONLY|linux.O_NONBLOCK, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{name: "pipe-read", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			r, _, err := makeFileOpsPipeFDs(task, e.argPage)
			return matrixFile{fd: r}, err
		}},
		{name: "pipe-write", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			_, w, err := makeFileOpsPipeFDs(task, e.argPage)
			return matrixFile{fd: w}, err
		}},
		{name: "eventfd", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			return fdOnly(sysFD(Eventfd2, task, 0, 0))
		}},
		{name: "eventfd-semaphore-ready", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			return fdOnly(sysFD(Eventfd2, task, 3, linux.EFD_SEMAPHORE))
		}},
		{name: "timerfd", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			return fdOnly(sysFD(TimerfdCreate, task, linux.CLOCK_MONOTONIC, 0))
		}},
		{name: "signalfd", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			mask := linux.SignalSetOf(linux.SIGUSR1)
			if err := putUserU64(task, e.argPage, uint64(mask)); err != nil {
				return matrixFile{}, err
			}
			return fdOnly(sysFD(Signalfd4, task, ^uintptr(0), uintptr(e.argPage), 8, 0))
		}},
		{name: "epoll-empty", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			return fdOnly(sysFD(EpollCreate1, task, 0))
		}},
		{name: "epoll-ready", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			ep, err := sysFD(EpollCreate1, task, 0)
			if err != nil {
				return matrixFile{}, err
			}
			efd, err := sysFD(Eventfd2, task, 1, 0)
			if err != nil {
				return matrixFile{}, err
			}
			ev := make([]byte, 12)
			binary.LittleEndian.PutUint32(ev, linux.EPOLLIN)
			if _, err := task.CopyOutBytes(e.argPage, ev); err != nil {
				return matrixFile{}, err
			}
			_, err = sysFD(EpollCtl, task, uintptr(ep), linux.EPOLL_CTL_ADD, uintptr(efd), uintptr(e.argPage))
			return matrixFile{fd: ep}, err
		}},
		{name: "inotify", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			return fdOnly(sysFD(InotifyInit1, task, 0))
		}},
		{name: "pidfd", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			return fdOnly(sysFD(PIDFDOpen, task, uintptr(task.ThreadGroup().ID()), 0))
		}},
		{name: "memfd", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			name, err := e.putString(task, "matrix")
			if err != nil {
				return matrixFile{}, err
			}
			return fdOnly(sysFD(MemfdCreate, task, uintptr(name), 0))
		}},
		{name: "io_uring", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			fd, _, _, _, err := setupRingForTask(task, e.argPage, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
			return matrixFile{fd: fd}, err
		}},
		{name: "mqueue", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			name, err := e.putString(task, fmt.Sprintf("mx%d", e.next()))
			if err != nil {
				return matrixFile{}, err
			}
			return fdOnly(sysFD(MqOpen, task, uintptr(name), linux.O_RDWR|linux.O_CREAT, 0o600, 0))
		}},
		{name: "fsopen", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			name, err := e.putString(task, "tmpfs")
			if err != nil {
				return matrixFile{}, err
			}
			return fdOnly(sysFD(FSOpen, task, uintptr(name), 0))
		}},
		{name: "open_tree-clone", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			name, err := e.putString(task, mxTmp)
			if err != nil {
				return matrixFile{}, err
			}
			fd, err := sysFD(OpenTree, task, ^uintptr(99), uintptr(name), linux.OPEN_TREE_CLONE)
			return matrixFile{fd: fd, relPath: "."}, err
		}},
		{name: "unix-stream-pair", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			a, err := e.socketPair(task, int32(linux.SOCK_STREAM))
			return matrixFile{fd: a, socket: sockTriple(linux.AF_UNIX, linux.SOCK_STREAM)}, err
		}},
		{name: "unix-dgram-pair", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			a, err := e.socketPair(task, int32(linux.SOCK_DGRAM))
			return matrixFile{fd: a, socket: sockTriple(linux.AF_UNIX, linux.SOCK_DGRAM)}, err
		}},
		{name: "unix-seqpacket-pair", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			a, err := e.socketPair(task, int32(linux.SOCK_SEQPACKET))
			return matrixFile{fd: a, socket: sockTriple(linux.AF_UNIX, linux.SOCK_SEQPACKET)}, err
		}},
		{name: "tcp4-connected", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			c, _, _, err := e.tcpPair(task, linux.AF_INET)
			return matrixFile{fd: c, sockaddr: inet4Addr(0), socket: sockTriple(linux.AF_INET, linux.SOCK_STREAM)}, err
		}},
		{name: "tcp4-accepted", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			_, s, _, err := e.tcpPair(task, linux.AF_INET)
			return matrixFile{fd: s, sockaddr: inet4Addr(0), socket: sockTriple(linux.AF_INET, linux.SOCK_STREAM)}, err
		}},
		{name: "tcp4-listener", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			_, _, l, err := e.tcpPair(task, linux.AF_INET)
			return matrixFile{fd: l, sockaddr: inet4Addr(0), socket: sockTriple(linux.AF_INET, linux.SOCK_STREAM)}, err
		}},
		{name: "tcp6-connected", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			c, _, _, err := e.tcpPair(task, linux.AF_INET6)
			return matrixFile{fd: c, sockaddr: inet6Addr(0), socket: sockTriple(linux.AF_INET6, linux.SOCK_STREAM)}, err
		}},
		{name: "udp4-connected", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			fd, err := e.udpConnected(task, linux.AF_INET)
			return matrixFile{fd: fd, sockaddr: inet4Addr(0), socket: sockTriple(linux.AF_INET, linux.SOCK_DGRAM)}, err
		}},
		{name: "udp6-connected", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			fd, err := e.udpConnected(task, linux.AF_INET6)
			return matrixFile{fd: fd, sockaddr: inet6Addr(0), socket: sockTriple(linux.AF_INET6, linux.SOCK_DGRAM)}, err
		}},
		{name: "pty-master", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			fd, err := mxOpen(task, "/dev/pts/ptmx", linux.O_RDWR|linux.O_NOCTTY, 0)
			return matrixFile{fd: fd, absPath: "/dev/pts/ptmx"}, err
		}},
		{name: "pty-replica", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			m, err := mxOpen(task, "/dev/pts/ptmx", linux.O_RDWR|linux.O_NOCTTY, 0)
			if err != nil {
				return matrixFile{}, err
			}
			// Ask the master for its replica number.
			if _, _, err := Ioctl(task, 0, arch.SyscallArguments{
				{Value: uintptr(m)}, {Value: linux.TIOCGPTN}, {Value: uintptr(e.argPage)},
			}); err != nil {
				return matrixFile{}, fmt.Errorf("TIOCGPTN: %w", err)
			}
			var n [4]byte
			if _, err := task.CopyInBytes(e.argPage, n[:]); err != nil {
				return matrixFile{}, err
			}
			best := hostarch.ByteOrder.Uint32(n[:])
			p := fmt.Sprintf("/dev/pts/%d", best)
			fd, err := mxOpen(task, p, linux.O_RDWR|linux.O_NOCTTY, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{name: "overlay-lower-file", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/m/f%d", mxOvl, e.overlaySlot())
			fd, err := mxOpen(task, p, linux.O_RDWR, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{name: "overlay-lower-dir", open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/m/d%d", mxOvl, e.overlaySlot())
			fd, err := mxOpen(task, p, linux.O_RDONLY|linux.O_DIRECTORY, 0)
			return matrixFile{fd: fd, relPath: "x", mutableChild: true, absPath: p}, err
		}},
	}
}

// overlaySlot returns the next unused overlay lower file or directory. The
// mount holds mxOvlFiles of each, and one batch uses at most
// offTaskMaxChains instances.
func (e *offTaskEnv) overlaySlot() int {
	return e.slot("overlay")
}

// slot returns the next slot file or directory of the mount that name
// identifies. Each mount holds mxOvlFiles of each, and one batch uses at
// most offTaskMaxChains instances of a kind.
func (e *offTaskEnv) slot(name string) int {
	n := e.slots[name]
	e.slots[name] = (n + 1) % mxOvlFiles
	return n
}

// pathKind returns a kind that opens one existing path.
func pathKind(name, path string, dir bool, relPath string) offTaskKind {
	return offTaskKind{name: name, shared: true, open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
		fd, err := mxOpenAny(task, path, dir)
		return matrixFile{fd: fd, absPath: path, relPath: relPath}, err
	}}
}

// preferredChild returns the entry that path opcodes use below a directory.
func preferredChild(ents []mxEntry) string {
	if len(ents) == 0 {
		return "x"
	}
	for _, name := range []string{"null", "0", "environ", "mem"} {
		if slices.ContainsFunc(ents, func(ent mxEntry) bool { return ent.name == name }) {
			return name
		}
	}
	return ents[0].name
}

// dirKinds returns one kind for dir itself and one for each entry below it,
// down to depth levels. Entries that cannot be opened are skipped.
func dirKinds(task *kernel.Task, prefix, dir string, depth int, skip func(string) bool) []offTaskKind {
	ents, err := mxListDir(task, dir)
	if err != nil {
		return nil
	}
	kinds := []offTaskKind{pathKind(prefix, dir, true, preferredChild(ents))}
	for _, ent := range ents {
		p := dir + "/" + ent.name
		if skip != nil && skip(ent.name) {
			continue
		}
		name := prefix + "/" + ent.name
		if ent.typ == linux.DT_DIR {
			if depth > 1 {
				kinds = append(kinds, dirKinds(task, name, p, depth-1, nil)...)
			} else {
				kinds = append(kinds, pathKind(name, p, true, "x"))
			}
			continue
		}
		fd, err := mxOpenAny(task, p, false)
		if err != nil {
			continue
		}
		if f := task.FDTable().Remove(task, fd); f != nil {
			f.DecRef(task)
		}
		kinds = append(kinds, pathKind(name, p, false, ""))
	}
	return kinds
}

// kinds builds the full kind axis on the task.
func (e *offTaskEnv) kinds(t *testing.T) []offTaskKind {
	t.Helper()
	var kinds []offTaskKind
	e.h.run(t, func(task *kernel.Task) error {
		defer e.cleanupFDs(task)
		kinds = append(kinds, offTaskStaticKinds()...)
		kinds = append(kinds, offTaskHostFilesystemKinds()...)
		triples, _ := probeSocketTriples(task)
		for _, tr := range triples {
			kinds = append(kinds, socketKind(tr))
		}
		pid := fmt.Sprintf("/proc/%d", task.ThreadGroup().ID())
		isPID := func(name string) bool {
			var n int
			_, err := fmt.Sscanf(name, "%d", &n)
			return err == nil
		}
		kinds = append(kinds, dirKinds(task, "proc", "/proc", 4, isPID)...)
		kinds = append(kinds, pathKind("proc>self", "/proc", true, "self/environ"), pathKind("proc>thread-self", "/proc", true, "thread-self/environ"))
		kinds = append(kinds, dirKinds(task, "proc/pid", pid, 2, func(n string) bool { return n == "task" })...)
		kinds = append(kinds, pathKind("proc/pid/task/tid", fmt.Sprintf("%s/task/%d", pid, task.ThreadID()), true, "mem"))
		kinds = append(kinds, dirKinds(task, "sys", "/sys", 3, nil)...)
		kinds = append(kinds, dirKinds(task, "dev", "/dev", 2, nil)...)
		kinds = append(kinds, dirKinds(task, "cgroup2", mxCgroup+"/mx", 1, nil)...)
		kinds = append(kinds, dirKinds(task, "bpf", mxBPF, 1, nil)...)
		kinds = append(kinds, dirKinds(task, "binder", mxBinder, 2, nil)...)
		kinds = append(kinds, pathKind("ext4ro-file", mxExt4RO+"/hello.txt", false, ""), pathKind("ext4ro-dir", mxExt4RO+"/dir", true, "hard.txt"))
		return nil
	})
	return kinds
}

func putUserU64(task *kernel.Task, addr hostarch.Addr, v uint64) error {
	var b [8]byte
	hostarch.ByteOrder.PutUint64(b[:], v)
	_, err := task.CopyOutBytes(addr, b[:])
	return err
}
