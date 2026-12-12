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

// TestHandleUserFaultPresence checks that HandleUserFault reports whether the
// faulting page was already mapped. A write to a cold read-only mapping finds
// no PMA and must report absent, while the same write after a populating read
// fault finds the PMA and must report present. Linux reports the same
// distinction in the present bit of the page fault error code.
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
	cold := roAddr + hostarch.Addr(hostarch.PageSize)
	touch := rwAddr + hostarch.Addr(hostarch.PageSize)
	hi := roAddr
	if rwAddr > hi {
		hi = rwAddr
	}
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
	if present, err := manager.HandleUserFault(ctx, touch, hostarch.Write, 0); err != nil || present {
		t.Errorf("HandleUserFault(cold PROT_WRITE write) = (%v, %v), want (false, nil)", present, err)
	}
	if present, err := manager.HandleUserFault(ctx, touch, hostarch.Write, 0); err != nil || !present {
		t.Errorf("HandleUserFault(retouched PROT_WRITE write) = (%v, %v), want (true, nil)", present, err)
	}
	if present, err := manager.HandleUserFault(ctx, unmapped, hostarch.Read, 0); err != linuxerr.EFAULT || present {
		t.Errorf("HandleUserFault(unmapped read) = (%v, %v), want (false, EFAULT)", present, err)
	}
}
