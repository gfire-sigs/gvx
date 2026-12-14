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

package gvx

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/hostlockdown"
)

func resetProcessExtensionLockdownForTest(t *testing.T) {
	t.Helper()
	procLockdownMu.Lock()
	extLockdownMu.Lock()
	prev := extLockdownRecvMsgFD
	extLockdownRecvMsgFD = nil
	extLockdownMu.Unlock()
	procLockdownMu.Unlock()
	t.Cleanup(func() {
		procLockdownMu.Lock()
		extLockdownMu.Lock()
		extLockdownRecvMsgFD = prev
		extLockdownMu.Unlock()
		procLockdownMu.Unlock()
	})
}

func newFakeProcessLockdown() (
	applyFn func(hostlockdown.Options) (hostlockdown.Status, error),
	isLockedFn func() bool,
	locked *atomic.Bool,
	applyCount *atomic.Int32,
) {
	locked = &atomic.Bool{}
	applyCount = &atomic.Int32{}
	var mu sync.Mutex
	applyFn = func(opts hostlockdown.Options) (hostlockdown.Status, error) {
		mu.Lock()
		defer mu.Unlock()
		if locked.Load() {
			return hostlockdown.Status{Applied: true}, nil
		}
		if opts.InstallSyscallFilter != nil {
			if err := opts.InstallSyscallFilter(); err != nil {
				return hostlockdown.Status{}, err
			}
		}
		applyCount.Add(1)
		if opts.OnApplied != nil {
			opts.OnApplied()
		}
		locked.Store(true)
		return hostlockdown.Status{Applied: true}, nil
	}
	isLockedFn = locked.Load
	return applyFn, isLockedFn, locked, applyCount
}

func makeTestSandboxWithExt(name string, needsHelper bool, recvMsgFDs []int) *Sandbox {
	ext := &conformanceExtension{
		name:             name,
		needsHelperSpawn: needsHelper,
		recvMsgFDs:       recvMsgFDs,
	}
	bound := &conformanceBound{
		ext:       ext,
		abortCh:   make(chan struct{}),
		blockedCh: make(chan struct{}),
	}
	return &Sandbox{
		boundExts:     []boundExtEntry{{name: name, bound: bound}},
		extRecvMsgFDs: slices.Clone(recvMsgFDs),
	}
}

type hookExtension struct {
	name   string
	onOpen func() error
}

func (e *hookExtension) Name() string                 { return e.name }
func (e *hookExtension) Validate(ValidationEnv) error { return nil }
func (e *hookExtension) OpenPreLockdown(context.Context, PreLockdownEnv) (BoundExtension, error) {
	if e.onOpen != nil {
		if err := e.onOpen(); err != nil {
			return nil, err
		}
	}
	return &conformanceBound{
		ext:       &conformanceExtension{name: e.name},
		abortCh:   make(chan struct{}),
		blockedCh: make(chan struct{}),
	}, nil
}

// +checklocksignore
func isProcLockdownRLockedForTest() bool {
	if procLockdownMu.TryLock() {
		procLockdownMu.Unlock()
		return false
	}
	return true
}

func TestApplyHostLockdownConcurrentExtensionGrants(t *testing.T) {
	t.Run("sandbox-without-grants-wins-blocks-ungranted-recvmsgfd", func(t *testing.T) {
		resetProcessExtensionLockdownForTest(t)
		baseApply, isLockedFn, _, applyCount := newFakeProcessLockdown()

		aEntered := make(chan struct{})
		releaseA := make(chan struct{})
		var enteredOnce sync.Once
		applyFn := func(opts hostlockdown.Options) (hostlockdown.Status, error) {
			enteredOnce.Do(func() {
				close(aEntered)
				<-releaseA
			})
			return baseApply(opts)
		}

		sbNoExt := &Sandbox{}
		sbWithFD := makeTestSandboxWithExt("gpu", false, []int{77})

		errChA := make(chan error, 1)
		errChB := make(chan error, 1)
		go func() {
			_, err := sbNoExt.applyHostLockdownWith(applyFn, isLockedFn, func() error { return nil })
			errChA <- err
		}()
		<-aEntered
		go func() {
			_, err := sbWithFD.applyHostLockdownWith(applyFn, isLockedFn, func() error { return nil })
			errChB <- err
		}()
		close(releaseA)

		if err := <-errChA; err != nil {
			t.Fatalf("first sandbox without extensions failed: %v", err)
		}
		if err := <-errChB; !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("second sandbox with ungranted RecvMsgFD err = %v, want ErrLockdownActive", err)
		}
		if got := applyCount.Load(); got != 1 {
			t.Fatalf("hostlockdown install count = %d, want 1", got)
		}
		if extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: []int{77}}, deviceGrants{}) {
			t.Fatal("extLockdownRecvMsgFD was poisoned with ungranted FD 77")
		}
		extLockdownMu.Lock()
		recorded := extLockdownRecvMsgFD
		extLockdownMu.Unlock()
		if recorded == nil || len(recorded) != 0 {
			t.Fatalf("extLockdownRecvMsgFD = %v, want non-nil empty map", recorded)
		}
	})

	t.Run("sandbox-with-grants-wins-allows-matching-rejects-ungranted", func(t *testing.T) {
		resetProcessExtensionLockdownForTest(t)
		applyFn, isLockedFn, _, _ := newFakeProcessLockdown()

		sbFirst := makeTestSandboxWithExt("first", false, []int{42})
		if _, err := sbFirst.applyHostLockdownWith(applyFn, isLockedFn, func() error { return nil }); err != nil {
			t.Fatalf("first sandbox applyHostLockdownWith: %v", err)
		}

		sbNoExt := &Sandbox{}
		if _, err := sbNoExt.applyHostLockdownWith(applyFn, isLockedFn, func() error { return nil }); err != nil {
			t.Fatalf("second sandbox without extensions failed: %v", err)
		}

		sbMatching := makeTestSandboxWithExt("matching", false, []int{42})
		if _, err := sbMatching.applyHostLockdownWith(applyFn, isLockedFn, func() error { return nil }); err != nil {
			t.Fatalf("second sandbox with matching RecvMsgFD failed: %v", err)
		}

		sbExtraFD := makeTestSandboxWithExt("extra-fd", false, []int{42, 99})
		if _, err := sbExtraFD.applyHostLockdownWith(applyFn, isLockedFn, func() error { return nil }); !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("second sandbox with ungranted FD 99 err = %v, want ErrLockdownActive", err)
		}
		if !extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: []int{42}}, deviceGrants{}) {
			t.Fatal("recorded grant for FD 42 was lost")
		}
		if extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: []int{99}}, deviceGrants{}) {
			t.Fatal("recorded grant was poisoned with FD 99")
		}
	})

	t.Run("second-sandbox-with-needs-helper-spawn-and-helpers-rejected", func(t *testing.T) {
		resetProcessExtensionLockdownForTest(t)
		applyFn, isLockedFn, _, _ := newFakeProcessLockdown()

		sbFirst := &Sandbox{}
		if _, err := sbFirst.applyHostLockdownWith(applyFn, isLockedFn, func() error { return nil }); err != nil {
			t.Fatalf("first sandbox applyHostLockdownWith: %v", err)
		}

		sbSpawner := makeTestSandboxWithExt("spawner", true, nil)
		if _, err := sbSpawner.applyHostLockdownWith(applyFn, isLockedFn, func() error { return nil }); !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("second sandbox with NeedsHelperSpawn err = %v, want ErrLockdownActive", err)
		}

		sbHelper := &Sandbox{extHelpers: []*HelperProcess{{name: "orphan"}}}
		if _, err := sbHelper.applyHostLockdownWith(applyFn, isLockedFn, func() error { return nil }); !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("second sandbox with pre-spawned helper err = %v, want ErrLockdownActive", err)
		}
	})

	t.Run("external-direct-hostlockdown-apply-blocks-recording-and-ungranted", func(t *testing.T) {
		resetProcessExtensionLockdownForTest(t)
		applyFn, isLockedFn, locked, _ := newFakeProcessLockdown()
		locked.Store(true)

		sbWithFD := makeTestSandboxWithExt("gpu", false, []int{55})
		if _, err := sbWithFD.applyHostLockdownWith(applyFn, isLockedFn, func() error { return nil }); !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("sandbox after external hostlockdown.Apply err = %v, want ErrLockdownActive", err)
		}
		if extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: []int{55}}, deviceGrants{}) {
			t.Fatal("external lockdown path poisoned extLockdownRecvMsgFD with FD 55")
		}

		// Simulate an external hostlockdown.Apply winning before Apply acquires
		// lockdownMu so neither InstallSyscallFilter nor OnApplied runs.
		racedApply := func(hostlockdown.Options) (hostlockdown.Status, error) {
			return hostlockdown.Status{Applied: true}, nil
		}
		if _, err := sbWithFD.applyHostLockdownWith(racedApply, func() bool { return false }, func() error { return nil }); !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("sandbox racing direct hostlockdown.Apply err = %v, want ErrLockdownActive", err)
		}
		if extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: []int{55}}, deviceGrants{}) {
			t.Fatal("raced external lockdown poisoned extLockdownRecvMsgFD with FD 55")
		}
	})

	t.Run("failed-apply-does-not-record-grants", func(t *testing.T) {
		resetProcessExtensionLockdownForTest(t)
		failErr := errors.New("probe failed")
		applyFn := func(opts hostlockdown.Options) (hostlockdown.Status, error) {
			if opts.InstallSyscallFilter != nil {
				if err := opts.InstallSyscallFilter(); err != nil {
					return hostlockdown.Status{}, err
				}
			}
			return hostlockdown.Status{}, failErr
		}
		sb := makeTestSandboxWithExt("gpu", false, []int{66})
		if _, err := sb.applyHostLockdownWith(applyFn, func() bool { return false }, func() error { return nil }); !errors.Is(err, failErr) {
			t.Fatalf("failed apply err = %v, want %v", err, failErr)
		}
		extLockdownMu.Lock()
		recorded := extLockdownRecvMsgFD
		extLockdownMu.Unlock()
		if recorded != nil {
			t.Fatalf("extLockdownRecvMsgFD = %v after failed apply, want nil", recorded)
		}
	})

	t.Run("disable-host-lockdown-syncs-with-inflight-apply", func(t *testing.T) {
		resetProcessExtensionLockdownForTest(t)
		baseApply, isLockedFn, _, _ := newFakeProcessLockdown()

		aEntered := make(chan struct{})
		releaseA := make(chan struct{})
		applyFn := func(opts hostlockdown.Options) (hostlockdown.Status, error) {
			close(aEntered)
			<-releaseA
			return baseApply(opts)
		}

		sbA := &Sandbox{}
		sbB := makeTestSandboxWithExt("ungranted-disabled", false, []int{88})
		if !sbB.hasExtensionLockdownState() {
			t.Fatal("sbB.hasExtensionLockdownState() = false, want true")
		}

		errChA := make(chan error, 1)
		go func() {
			_, err := sbA.applyHostLockdownWith(applyFn, isLockedFn, func() error { return nil })
			errChA <- err
		}()
		<-aEntered

		// While sbA holds procLockdownMu mid-Apply and locked is still false,
		// isProcessLockedDownSyncedWith must hold RLock until sbA releases Lock.
		bDone := make(chan error, 1)
		bStarted := make(chan struct{})
		go func() {
			close(bStarted)
			seenRLocked := false
			seenLocked := isProcessLockedDownSyncedWith(func() bool {
				seenRLocked = isProcLockdownRLockedForTest()
				return isLockedFn()
			})
			if !seenRLocked {
				bDone <- errors.New("isProcessLockedDownSyncedWith ran without holding procLockdownMu.RLock")
				return
			}
			if !seenLocked {
				bDone <- errors.New("observed locked=false during in-flight applyHostLockdown")
				return
			}
			bDone <- sbB.verifyActiveExtensionLockdown()
		}()
		<-bStarted
		close(releaseA)

		if err := <-errChA; err != nil {
			t.Fatalf("sbA applyHostLockdownWith: %v", err)
		}
		if err := <-bDone; !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("DisableHostLockdown sync verification err = %v, want ErrLockdownActive", err)
		}
	})

	t.Run("live-helper-registry-tracks-running-helpers", func(t *testing.T) {
		exe, env := testHelperBinary(t, "GVX_EXT_TEST_HELPER=1")
		hp, err := spawnHelperProcess(context.Background(), HelperSpec{
			Name: "live-helper-check",
			Path: exe,
			Args: []string{"-test.run=^TestExtensionHelperProcess$"},
			Env:  env,
		})
		if err != nil {
			t.Fatalf("spawnHelperProcess: %v", err)
		}
		pid := hp.PID()
		if !slices.Contains(liveExtensionHelperPIDs(), pid) {
			_ = hp.Close()
			t.Fatalf("liveExtensionHelperPIDs() = %v, want PID %d", liveExtensionHelperPIDs(), pid)
		}
		if err := hp.Close(); err != nil {
			t.Fatalf("hp.Close: %v", err)
		}
		if slices.Contains(liveExtensionHelperPIDs(), pid) {
			t.Fatalf("liveExtensionHelperPIDs() still contains reaped PID %d", pid)
		}
	})

	t.Run("concurrent-stress-race-free", func(t *testing.T) {
		resetProcessExtensionLockdownForTest(t)
		baseApply, isLockedFn, _, applyCount := newFakeProcessLockdown()

		type caseSpec struct {
			name        string
			needsHelper bool
			fds         []int
		}
		specs := []caseSpec{
			{name: "none-1"},
			{name: "none-2"},
			{name: "fd10-a", fds: []int{10}},
			{name: "fd10-b", fds: []int{10}},
			{name: "fd20-a", fds: []int{20}},
			{name: "fd20-b", fds: []int{20}},
			{name: "fd10-20", fds: []int{10, 20}},
			{name: "spawner-fd", needsHelper: true, fds: []int{30}},
			{name: "spawner-nofd", needsHelper: true},
		}
		var winnerIdx atomic.Int32
		winnerIdx.Store(-1)
		errs := make([]error, len(specs))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i, sp := range specs {
			wg.Add(1)
			go func(idx int, spec caseSpec) {
				defer wg.Done()
				var sb *Sandbox
				if spec.needsHelper || len(spec.fds) > 0 {
					sb = makeTestSandboxWithExt(spec.name, spec.needsHelper, spec.fds)
				} else {
					sb = &Sandbox{}
				}
				applyFn := func(opts hostlockdown.Options) (hostlockdown.Status, error) {
					origOnApplied := opts.OnApplied
					opts.OnApplied = func() {
						winnerIdx.Store(int32(idx))
						if origOnApplied != nil {
							origOnApplied()
						}
					}
					return baseApply(opts)
				}
				<-start
				_, errs[idx] = sb.applyHostLockdownWith(applyFn, isLockedFn, func() error { return nil })
			}(i, sp)
		}
		close(start)
		wg.Wait()

		if got := applyCount.Load(); got != 1 {
			t.Fatalf("hostlockdown install count = %d, want 1", got)
		}
		winner := int(winnerIdx.Load())
		if winner < 0 || winner >= len(specs) {
			t.Fatalf("winnerIdx = %d, want valid index in [0, %d)", winner, len(specs))
		}
		extLockdownMu.Lock()
		recorded := extLockdownRecvMsgFD
		extLockdownMu.Unlock()
		if recorded == nil {
			t.Fatal("extLockdownRecvMsgFD = nil after winning apply")
		}
		for i, sp := range specs {
			satisfied := extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: sp.fds}, deviceGrants{})
			switch {
			case i == winner:
				if errs[i] != nil {
					t.Errorf("winner %q failed: %v", sp.name, errs[i])
				}
				if !satisfied {
					t.Errorf("winner %q FDs %v not recorded in extLockdownRecvMsgFD", sp.name, sp.fds)
				}
			case sp.needsHelper:
				if !errors.Is(errs[i], ErrLockdownActive) {
					t.Errorf("losing helper spec %q err = %v, want ErrLockdownActive", sp.name, errs[i])
				}
			case satisfied:
				if errs[i] != nil {
					t.Errorf("compatible spec %q err = %v, want nil", sp.name, errs[i])
				}
			default:
				if !errors.Is(errs[i], ErrLockdownActive) {
					t.Errorf("incompatible spec %q err = %v, want ErrLockdownActive", sp.name, errs[i])
				}
			}
		}
	})
}

func TestExtensionConcurrentRealLockdown(t *testing.T) {
	for _, mode := range []string{"ordered", "concurrent", "midloop", "helper-cleanup"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			exe, env := testHelperBinary(
				t,
				"GVX_EXT_CONCURRENT_LOCKDOWN_HELPER="+mode,
				"GORACE=atexit_sleep_ms=0",
			)
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestExtensionConcurrentRealLockdownHelper$", "-test.v")
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("child lockdown test (%s) failed: %v\n%s", mode, err, out)
			}
			if !bytes.Contains(out, []byte("--- PASS: TestExtensionConcurrentRealLockdownHelper")) {
				t.Fatalf("child lockdown test (%s) did not report PASS:\n%s", mode, out)
			}
		})
	}
}

// TestExtensionConcurrentRealLockdownHelper runs inside a child test binary so
// real hostlockdown.Apply executes without locking the parent test process.
func TestExtensionConcurrentRealLockdownHelper(t *testing.T) {
	mode := os.Getenv("GVX_EXT_CONCURRENT_LOCKDOWN_HELPER")
	if mode == "" {
		return
	}
	filter := extensionTestSyscallFilter()

	switch mode {
	case "ordered":
		sbNoExt := &Sandbox{}
		if _, err := sbNoExt.applyHostLockdownWith(hostlockdown.Apply, hostlockdown.IsLockedDown, filter); err != nil {
			t.Fatalf("first sandbox real applyHostLockdown: %v", err)
		}
		sbWithFD := makeTestSandboxWithExt("ungranted", false, []int{99})
		if _, err := sbWithFD.applyHostLockdownWith(hostlockdown.Apply, hostlockdown.IsLockedDown, filter); !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("second sandbox real applyHostLockdown err = %v, want ErrLockdownActive", err)
		}
		if extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: []int{99}}, deviceGrants{}) {
			t.Fatal("extLockdownRecvMsgFD was poisoned after real lockdown")
		}
		sbOpen := &Sandbox{
			cfg:      Config{Extensions: []Extension{&conformanceExtension{name: "late-fd", recvMsgFDs: []int{99}}}},
			platName: "test",
		}
		if err := sbOpen.openExtensions(context.Background()); !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("openExtensions after real lockdown err = %v, want ErrLockdownActive", err)
		}
		_ = sbOpen.Close()

	case "concurrent":
		sbNoExt := &Sandbox{}
		sbWithFD := makeTestSandboxWithExt("concurrent-fd", false, []int{99})
		start := make(chan struct{})
		errChA := make(chan error, 1)
		errChB := make(chan error, 1)
		go func() {
			<-start
			_, err := sbNoExt.applyHostLockdownWith(hostlockdown.Apply, hostlockdown.IsLockedDown, filter)
			errChA <- err
		}()
		go func() {
			<-start
			_, err := sbWithFD.applyHostLockdownWith(hostlockdown.Apply, hostlockdown.IsLockedDown, filter)
			errChB <- err
		}()
		close(start)

		errA := <-errChA
		errB := <-errChB
		if errA != nil {
			t.Fatalf("sandbox without extensions failed under concurrent real lockdown: %v", errA)
		}
		hasGrant := extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: []int{99}}, deviceGrants{})
		if errB == nil && !hasGrant {
			t.Fatal("sandbox with RecvMsgFD 99 succeeded without FD 99 in recorded process lockdown grants")
		}
		if errB != nil && !errors.Is(errB, ErrLockdownActive) {
			t.Fatalf("sandbox with RecvMsgFD 99 returned unexpected error: %v", errB)
		}
		if errB != nil && hasGrant {
			t.Fatal("sandbox with RecvMsgFD 99 failed with ErrLockdownActive despite FD 99 being recorded")
		}

	case "midloop":
		// Extension 1 requests FD 99 before lockdown; Extension 2 triggers real
		// lockdown via another sandbox mid-loop. openExtensions must catch
		// Extension 1's ungranted FD immediately instead of returning nil.
		ext1 := &conformanceExtension{name: "early-fd", recvMsgFDs: []int{99}}
		ext2 := &hookExtension{
			name: "triggers-lockdown",
			onOpen: func() error {
				sbOther := &Sandbox{}
				_, err := sbOther.applyHostLockdownWith(hostlockdown.Apply, hostlockdown.IsLockedDown, filter)
				return err
			},
		}
		sb := &Sandbox{
			cfg:      Config{Extensions: []Extension{ext1, ext2}},
			platName: "test",
		}
		if err := sb.openExtensions(context.Background()); !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("openExtensions mid-loop lockdown err = %v, want ErrLockdownActive", err)
		}
		if extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: []int{99}}, deviceGrants{}) {
			t.Fatal("mid-loop openExtensions poisoned extLockdownRecvMsgFD with FD 99")
		}
		_ = sb.Close()

	case "helper-cleanup":
		// Sandbox B spawns a real helper before Sandbox A applies real lockdown.
		// Sandbox B must fail with ErrLockdownActive and close cleanly.
		spawningExt := &conformanceExtension{
			name:             "prelockdown-helper",
			needsHelperSpawn: true,
			spawnRealHelper:  true,
		}
		sbB := &Sandbox{
			cfg:      Config{Extensions: []Extension{spawningExt}},
			platName: "test",
		}
		if err := sbB.openExtensions(context.Background()); err != nil {
			t.Fatalf("sbB.openExtensions before lockdown: %v", err)
		}
		sbA := &Sandbox{}
		if _, err := sbA.applyHostLockdownWith(hostlockdown.Apply, hostlockdown.IsLockedDown, filter); err != nil {
			_ = sbB.Close()
			t.Fatalf("sbA real applyHostLockdown: %v", err)
		}
		if _, err := sbB.applyHostLockdownWith(hostlockdown.Apply, hostlockdown.IsLockedDown, filter); !errors.Is(err, ErrLockdownActive) {
			_ = sbB.Close()
			t.Fatalf("sbB real applyHostLockdown err = %v, want ErrLockdownActive", err)
		}
		if err := sbB.Close(); err != nil {
			t.Fatalf("sbB.Close() after ErrLockdownActive: %v", err)
		}

	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
}
