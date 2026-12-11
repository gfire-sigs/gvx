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

//go:build windows

package systrap

import (
	"fmt"
	"runtime"

	"z.gfire.dev/gvx/internal/xsys/unix"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/usermem"
)

// probeMM is the minimal MemoryManager of Probe.
type probeMM struct {
	usermem.IO
	as platform.AddressSpace
}

// MMap accepts a mapping at a fixed address, which is what the trampoline
// islands need. The probe has no memory manager that could place anything else.
func (*probeMM) MMap(_ context.Context, opts memmap.MMapOpts) (hostarch.Addr, error) {
	if opts.Fixed {
		return opts.Addr, nil
	}
	return 0, unix.ENOSYS
}

func (m *probeMM) AddressSpace() platform.AddressSpace { return m.as }

func (*probeMM) FindVMAByName(hostarch.AddrRange, string) (hostarch.Addr, uint64, error) {
	return 0, 0, unix.ENOENT
}

// WithPinnedMappings fails, because the probe has no memory manager that
// holds mappings.
func (*probeMM) WithPinnedMappings(context.Context, hostarch.Addr, int, func(safemem.BlockSeq) error) error {
	return unix.ENOSYS
}

// installCode maps one page of guest code, patched at once, without a memory
// file. Probe uses it, because Probe has no memory manager.
func (as *addressSpace) installCode(ctx context.Context, mm platform.MemoryManager, base uint64, code []byte) error {
	pg, err := as.p.priv.alloc()
	if err != nil {
		return err
	}
	copy(pg.bytes(), code)
	sites, slots, _, _, err := as.patchPage(ctx, mm, base, pg.bytes(), false, nil)
	if err != nil {
		as.p.priv.release(pg)
		return err
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if err := as.win.Map(base, blockSize, &pg.chunk.ref, pg.off, viewReadExec); err != nil {
		as.discardSlotRefs(slots)
		as.p.priv.release(pg)
		return err
	}
	as.patchSeq++
	as.blocks[base] = &execBlock{base: base, state: blockExec, priv: pg, hasPriv: true, sites: sites, slots: slots, gen: as.patchSeq}
	return flushInstructionCache(as.sp.proc, uintptr(base), blockSize)
}

// installData maps one zeroed page of guest data without a memory file.
func (as *addressSpace) installData(base uint64) error {
	pg, err := as.p.priv.alloc()
	if err != nil {
		return err
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if err := as.win.Map(base, blockSize, &pg.chunk.ref, pg.off, viewReadWrite); err != nil {
		as.p.priv.release(pg)
		return err
	}
	return nil
}

// Probe starts the stub host, runs a short guest program that makes probeCalls
// system calls, and stops everything. It proves that the host starts stubs, that
// the debug object delivers the traps, and how long one round trip takes.
func Probe() (ProbeInfo, error) {
	traceMuted.Store(true)
	defer traceMuted.Store(false)
	p, err := New()
	if err != nil {
		return ProbeInfo{}, err
	}
	defer p.Close()
	info := ProbeInfo{
		Arch:            runtime.GOARCH,
		PageSize:        blockSize,
		ProtocolVersion: hostProtocolVersion,
		UserMin:         p.userMin,
		UserMax:         p.userMax,
	}
	as, err := newAddressSpace(p)
	if err != nil {
		return info, &ErrUnavailable{Host: "windows/" + runtime.GOARCH, Reason: fmt.Sprintf("the stub process failed: %v", err)}
	}
	defer as.Release()
	info.StubPID = int(as.sp.pid)

	const codeAddr, stackAddr = 0x5555_0000_0000, 0x7000_0000_0000
	mm := &probeMM{as: as}
	if err := as.installCode(context.Background(), mm, codeAddr, probeProgram(probeCalls)); err != nil {
		return info, err
	}
	if err := as.installData(stackAddr); err != nil {
		return info, err
	}
	rt, err := runProbeLoop(p, mm, codeAddr, stackAddr)
	if err != nil {
		return info, err
	}
	info.RoundTrip = rt
	return info, nil
}
