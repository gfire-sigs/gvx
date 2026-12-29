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

import (
	"encoding/binary"
	"runtime"
	"slices"
	"sync"
	"weak"

	"z.gfire.dev/gvx/internal/weakmap"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/ebpf"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ebpffd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// This file has the commands that a runtime needs to change the device rules
// of a cgroup: it finds its program by identifier and replaces it. As in the
// upstream code, the programs have no effect.

// bpfAttrReplaceFD is replace_bpf_fd of BPF_PROG_ATTACH, a uint32.
const bpfAttrReplaceFD = 16

// devicePrograms finds the CGROUP_DEVICE programs of a kernel by identifier.
// It does not keep them alive. A restored kernel starts with an empty table.
type devicePrograms struct {
	mu sync.Mutex
	// +checklocks:mu
	last ebpf.BPFID
	// +checklocks:mu
	byID map[ebpf.BPFID]weak.Pointer[ebpf.Program]
}

var deviceProgramTables weakmap.Map[kernel.Kernel, *devicePrograms]

func deviceProgramsOf(k *kernel.Kernel) *devicePrograms {
	p, _ := deviceProgramTables.LoadOrStore(k, func() *devicePrograms {
		return &devicePrograms{byID: make(map[ebpf.BPFID]weak.Pointer[ebpf.Program])}
	})
	return p
}

// nextID returns an identifier that no program had before.
func (p *devicePrograms) nextID() ebpf.BPFID {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.last++
	return p.last
}

func (p *devicePrograms) add(prog *ebpf.Program) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.byID[prog.ID()] = weak.Make(prog)
	runtime.AddCleanup(prog, func(id ebpf.BPFID) {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.byID, id)
	}, prog.ID())
}

func (p *devicePrograms) get(id ebpf.BPFID) *ebpf.Program {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.byID[id].Value()
}

// deviceProgram returns the program of descriptor fd.
func deviceProgram(t *kernel.Task, fd int32) (*ebpf.Program, error) {
	file := t.GetFile(fd)
	if file == nil {
		return nil, linuxerr.EBADF
	}
	defer file.DecRef(t)
	impl, ok := file.Impl().(*ebpffd.ProgramFD)
	if !ok {
		return nil, linuxerr.EINVAL
	}
	return impl.Program(), nil
}

// bpfDeviceCommand runs the commands that the upstream Bpf lacks. It reports
// false for a command that belongs to the upstream code.
func bpfDeviceCommand(t *kernel.Task, cmd int32, attrAddr hostarch.Addr, size uint64) (uintptr, bool, error) {
	switch cmd {
	case linux.BPF_OBJ_GET_INFO_BY_FD, linux.BPF_PROG_GET_FD_BY_ID, linux.BPF_PROG_ATTACH:
	default:
		return 0, false, nil
	}
	attr, err := bpfCopyAttr(t, attrAddr, size)
	if err != nil {
		return 0, true, err
	}
	switch cmd {
	case linux.BPF_OBJ_GET_INFO_BY_FD:
		length := bpfAttrU32(attr, bpfAttrInfoLen)
		if uint64(length) > uint64(hostarch.PageSize) {
			return 0, true, linuxerr.E2BIG
		}
		prog, err := deviceProgram(t, bpfAttrFD(attr, bpfAttrInfoFD))
		if err != nil {
			return 0, true, err
		}
		info := make([]byte, bpfProgInfoSize)
		binary.LittleEndian.PutUint32(info[bpfProgInfoType:], uint32(prog.ProgType()))
		binary.LittleEndian.PutUint32(info[bpfProgInfoID:], uint32(prog.ID()))
		return 0, true, bpfCopyInfo(t, attr, attrAddr, size, info)
	case linux.BPF_PROG_GET_FD_BY_ID:
		if !t.HasRootCapability(linux.CAP_SYS_ADMIN) {
			return 0, true, linuxerr.EPERM
		}
		prog := deviceProgramsOf(t.Kernel()).get(ebpf.BPFID(bpfAttrU32(attr, 0)))
		if prog == nil {
			return 0, true, linuxerr.ENOENT
		}
		file, err := ebpffd.New(t, t.Kernel().VFS(), uint32(linux.O_RDWR), prog)
		if err != nil {
			return 0, true, err
		}
		defer file.DecRef(t)
		fd, err := t.NewFDFrom(0, file, kernel.FDFlags{CloseOnExec: true})
		return uintptr(fd), true, err
	default:
		flags := bpfAttrU32(attr, bpfAttrAttachFlags)
		if flags&linux.BPF_F_REPLACE == 0 || linux.BPFAttachType(bpfAttrU32(attr, bpfAttrAttachType)) != linux.BPF_CGROUP_DEVICE {
			return 0, false, nil
		}
		return 0, true, bpfReplaceDevice(t, attr, flags)
	}
}

// bpfReplaceDevice runs BPF_PROG_ATTACH with BPF_F_REPLACE. Linux takes that
// flag only together with BPF_F_ALLOW_MULTI.
func bpfReplaceDevice(t *kernel.Task, attr []byte, flags uint32) error {
	if flags != linux.BPF_F_ALLOW_MULTI|linux.BPF_F_REPLACE {
		return linuxerr.EINVAL
	}
	prog, err := deviceProgram(t, bpfAttrFD(attr, bpfAttrAttachProgFD))
	if err != nil {
		return err
	}
	old, err := deviceProgram(t, bpfAttrFD(attr, bpfAttrReplaceFD))
	if err != nil {
		return err
	}
	target, err := bpfCgroupTarget(t, bpfAttrU32(attr, bpfAttrAttachTarget))
	if err != nil {
		return err
	}
	return target.WriteBPF(func(bpf *kernel.Cgroup2BPF, ancestors []*kernel.Cgroup2BPF) error {
		return replaceDevice(bpf, ancestors, old, prog)
	})
}

// replaceDevice puts prog in the place of old in the device slot of bpf. As in
// Linux, the ancestors must allow it, as they must for a new program.
func replaceDevice(bpf *kernel.Cgroup2BPF, ancestors []*kernel.Cgroup2BPF, old, prog *ebpf.Program) error {
	if err := cgroupBPFAttachCheckAncestors(ancestors, ebpf.CGROUP_DEVICE); err != nil {
		return err
	}
	slot := &bpf.Slots[ebpf.CGROUP_DEVICE]
	if len(slot.Progs) > 0 && uint32(slot.Flags) != linux.BPF_F_ALLOW_MULTI {
		return linuxerr.EPERM
	}
	at := slices.IndexFunc(slot.Progs, func(p *kernel.Cgroup2BPFProgram) bool { return p.Prog == old })
	if at < 0 {
		return linuxerr.ENOENT
	}
	if slices.ContainsFunc(slot.Progs, func(p *kernel.Cgroup2BPFProgram) bool { return p.Prog == prog }) {
		return linuxerr.EINVAL
	}
	slot.Progs[at] = &kernel.Cgroup2BPFProgram{Prog: prog, Flags: linux.BPF_F_ALLOW_MULTI}
	slot.Revision++
	return nil
}
