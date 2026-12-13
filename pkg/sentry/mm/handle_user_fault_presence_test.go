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

package mm

import (
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
)

// TestHandleUserFaultPresence checks that HandleUserFault reports whether a
// hardware-present PMA (non-empty effective permissions) already covered the
// faulting page. A write to a cold read-only mapping or an access to a
// PROT_NONE mapping (fresh or after MProtect on a populated page) must report
// absent, while a write after a populating read fault or after MProtect from
// PROT_READ|PROT_WRITE to PROT_READ must report present.
func TestHandleUserFaultPresence(t *testing.T) {
	mf, err := newCOWTestMemoryFile()
	if err != nil {
		t.Fatalf("newCOWTestMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)
	ls := linuxLimits(t)
	ctx := context.WithValues(context.Background(), map[any]any{
		pgalloc.CtxMemoryFile: mf,
		limits.CtxLimits:      ls,
	})
	manager, err := NewMemoryManager(faultPlatform{}, mf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.SetMmapLayout(arch.New(arch.Host), ls); err != nil {
		t.Fatalf("SetMmapLayout: %v", err)
	}

	// Large anonymous mappings stay lazy: MMap only populates small ones
	// eagerly, so every page starts without a PMA.
	length := 4 * uint64(hostarch.HugePageSize)
	roAddr, err := manager.MMap(ctx, memmap.MMapOpts{
		Length:   length,
		Perms:    hostarch.Read,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap(PROT_READ): %v", err)
	}
	rwAddr, err := manager.MMap(ctx, memmap.MMapOpts{
		Length:   length,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap(PROT_READ|PROT_WRITE): %v", err)
	}
	noneAddr, err := manager.MMap(ctx, memmap.MMapOpts{
		Length:   length,
		Perms:    hostarch.NoAccess,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap(PROT_NONE): %v", err)
	}
	cold := roAddr + hostarch.Addr(hostarch.PageSize)
	touch := rwAddr + hostarch.Addr(hostarch.PageSize)
	freshNone := noneAddr + hostarch.Addr(hostarch.PageSize)
	hi := max(roAddr, max(rwAddr, noneAddr))
	unmapped := (hi + hostarch.Addr(length) + hostarch.Addr(1<<30)).RoundDown()

	if present, err := manager.HandleUserFault(ctx, cold, hostarch.Write, 0); err != linuxerr.EPERM || present {
		t.Errorf("HandleUserFault(cold PROT_READ write) = (%v, %v), want (false, EPERM)", present, err)
	}
	if present, err := manager.HandleUserFault(ctx, cold, hostarch.Read, 0); err != nil || present {
		t.Errorf("HandleUserFault(cold PROT_READ read) = (%v, %v), want (false, nil)", present, err)
	}
	if present, err := manager.HandleUserFault(ctx, cold, hostarch.Write, 0); err != linuxerr.EPERM || !present {
		t.Errorf("HandleUserFault(prefaulted PROT_READ write) = (%v, %v), want (true, EPERM)", present, err)
	}
	if present, err := manager.HandleUserFault(ctx, freshNone, hostarch.Read, 0); err != linuxerr.EPERM || present {
		t.Errorf("HandleUserFault(fresh PROT_NONE read) = (%v, %v), want (false, EPERM)", present, err)
	}
	if present, err := manager.HandleUserFault(ctx, touch, hostarch.Write, 0); err != nil || present {
		t.Errorf("HandleUserFault(cold PROT_WRITE write) = (%v, %v), want (false, nil)", present, err)
	}
	if present, err := manager.HandleUserFault(ctx, touch, hostarch.Write, 0); err != nil || !present {
		t.Errorf("HandleUserFault(retouched PROT_WRITE write) = (%v, %v), want (true, nil)", present, err)
	}
	// MProtect from RW to RO keeps a hardware-present PMA; writes must report present.
	if err := manager.MProtect(touch, uint64(hostarch.PageSize), hostarch.Read, false); err != nil {
		t.Fatalf("MProtect(PROT_READ): %v", err)
	}
	if present, err := manager.HandleUserFault(ctx, touch, hostarch.Write, 0); err != linuxerr.EPERM || !present {
		t.Errorf("HandleUserFault(MProtect RW to RO write) = (%v, %v), want (true, EPERM)", present, err)
	}
	// MProtect to PROT_NONE keeps the backing PMA with NoAccess effectivePerms;
	// Linux clears the hardware present/valid bit, so faults must report absent.
	if err := manager.MProtect(touch, uint64(hostarch.PageSize), hostarch.NoAccess, false); err != nil {
		t.Fatalf("MProtect(PROT_NONE): %v", err)
	}
	if present, err := manager.HandleUserFault(ctx, touch, hostarch.Read, 0); err != linuxerr.EPERM || present {
		t.Errorf("HandleUserFault(populated then PROT_NONE read) = (%v, %v), want (false, EPERM)", present, err)
	}
	if present, err := manager.HandleUserFault(ctx, touch, hostarch.Write, 0); err != linuxerr.EPERM || present {
		t.Errorf("HandleUserFault(populated then PROT_NONE write) = (%v, %v), want (false, EPERM)", present, err)
	}
	if present, err := manager.HandleUserFault(ctx, unmapped, hostarch.Read, 0); err != linuxerr.EFAULT || present {
		t.Errorf("HandleUserFault(unmapped read) = (%v, %v), want (false, EFAULT)", present, err)
	}
}
