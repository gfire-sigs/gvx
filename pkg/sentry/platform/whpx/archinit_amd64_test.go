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

//go:build amd64

package whpx

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/ring0/pagetables"
)

const archInitSubprocEnv = "GVX_TEST_WHPX_ARCHINIT_SUBPROC"

func runInFreshSubprocess(t *testing.T) bool {
	t.Helper()
	if os.Getenv(archInitSubprocEnv) == "1" {
		return true
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.v")
	cmd.Env = append(os.Environ(), archInitSubprocEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("subprocess failed: %v\n%s", err, out)
	}
	passMarker := []byte("--- PASS: " + t.Name())
	skipMarker := []byte("--- SKIP: " + t.Name())
	if bytes.Contains(out, skipMarker) {
		t.Skipf("subprocess skipped %s", t.Name())
	}
	if !bytes.Contains(out, passMarker) {
		t.Fatalf("subprocess did not execute %s:\n%s", t.Name(), out)
	}
	return false
}

// TestArchInitDeferredUntilPlatformCreation verifies in a fresh process that
// package init and failed platform creation leave LA57 untouched. It also
// verifies concurrent platform and address-space creation without racing.
func TestArchInitDeferredUntilPlatformCreation(t *testing.T) {
	if !runInFreshSubprocess(t) {
		return
	}

	if archInitCalled.Load() {
		t.Fatal("archInit ran during package init before platform creation")
	}

	if runtime.GOOS != "windows" {
		if _, err := NewWithOptions(Options{}); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("NewWithOptions on %s = %v, want ErrUnsupported", runtime.GOOS, err)
		}
		if archInitCalled.Load() {
			t.Fatalf("NewWithOptions on %s called archInit before failing closed", runtime.GOOS)
		}
	}

	failBackend := newFakeBackend()
	failBackend.feats.hypervisorPresent = false
	if _, err := newPlatform(failBackend, testOptions()); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("newPlatform without hypervisor = %v, want ErrUnsupported", err)
	}
	if archInitCalled.Load() {
		t.Fatal("failed newPlatform called archInit before failing closed")
	}

	const workers = 4
	start := make(chan struct{})
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			opts := testOptions()
			opts.processors = 2
			p, err := newPlatform(newFakeBackend(), opts)
			if err != nil {
				errCh <- err
				return
			}
			as, err := p.NewAddressSpace(platformASOptions)
			if err != nil {
				_ = p.Close()
				errCh <- err
				return
			}
			as.Release()
			errCh <- p.Close()
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent newPlatform: %v", err)
		}
	}
	if !archInitCalled.Load() {
		t.Fatal("archInit did not run during platform creation")
	}
}

// TestImportingWHPXPreservesHostLA57PageTables verifies on LA57 hosts that
// importing whpx leaves 5-level page tables intact before WHPX starts.
func TestImportingWHPXPreservesHostLA57PageTables(t *testing.T) {
	if !runInFreshSubprocess(t) {
		return
	}
	cpuid.Initialize()
	if !cpuid.HostFeatureSet().HasFeature(cpuid.X86FeatureLA57) {
		t.Skip("host CPU does not advertise LA57")
	}

	const la57KernelStart = 0xff00000000000000
	kernelPT := pagetables.New(pagetables.NewRuntimeAllocator())
	kernelPT.Map(hostarch.Addr(la57KernelStart|0x400000), hostarch.PageSize, pagetables.MapOpts{
		AccessType: hostarch.ReadWrite,
		Global:     true,
	}, 0x1000)
	kernelPT.MarkReadOnlyShared()

	userPT := pagetables.NewWithUpper(pagetables.NewRuntimeAllocator(), kernelPT, la57KernelStart)
	if userPT == nil {
		t.Fatal("NewWithUpper returned nil for 5-level kernel page tables")
	}
}
