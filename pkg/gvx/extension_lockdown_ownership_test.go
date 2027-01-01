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
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/hostlockdown"
)

func resetProcessLockdownOwnershipForTest(t *testing.T) {
	t.Helper()
	procLockdownMu.Lock()
	lockdownOwnership.mu.Lock()
	prevOwner, prevApplying, prevApplyingCount, prevReserving := lockdownOwnership.owner, lockdownOwnership.applyActive, lockdownOwnership.applying, lockdownOwnership.reserving
	lockdownOwnership.owner = nil
	lockdownOwnership.applyActive = false
	lockdownOwnership.applying = 0
	lockdownOwnership.reserving = nil
	lockdownOwnership.mu.Unlock()
	procLockdownMu.Unlock()
	t.Cleanup(func() {
		procLockdownMu.Lock()
		lockdownOwnership.mu.Lock()
		lockdownOwnership.owner = prevOwner
		lockdownOwnership.applyActive = prevApplying
		lockdownOwnership.applying = prevApplyingCount
		lockdownOwnership.reserving = prevReserving
		lockdownOwnership.mu.Unlock()
		procLockdownMu.Unlock()
	})
}

func processLockdownOwnerForTest() *Sandbox {
	lockdownOwnership.mu.Lock()
	defer lockdownOwnership.mu.Unlock()
	return lockdownOwnership.owner
}

const promptLockdownTimeout = 2 * time.Second

func closeOnce(ch chan struct{}) func() {
	var once sync.Once
	return func() {
		once.Do(func() { close(ch) })
	}
}

func waitSignalForTest(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	timer := time.NewTimer(promptLockdownTimeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("%s did not arrive within %s", what, promptLockdownTimeout)
	}
}

func waitErrorForTest(t *testing.T, ch <-chan error, what string) error {
	t.Helper()
	timer := time.NewTimer(promptLockdownTimeout)
	defer timer.Stop()
	select {
	case err := <-ch:
		return err
	case <-timer.C:
		t.Fatalf("%s did not return within %s", what, promptLockdownTimeout)
		return nil
	}
}

func waitHelperExitForTest(t *testing.T, helper *HelperProcess, what string) {
	t.Helper()
	timer := time.NewTimer(promptLockdownTimeout)
	defer timer.Stop()
	select {
	case <-helper.Done():
	case <-timer.C:
		t.Fatalf("%s did not exit within %s", what, promptLockdownTimeout)
	}
}

// preOpenHelperExtension is a helper-dependent extension whose OpenPreLockdown
// signals entry and can block until released.
type preOpenHelperExtension struct {
	*conformanceExtension
	onOpen func()
}

var _ HelperSpawnExtension = (*preOpenHelperExtension)(nil)

func (*preOpenHelperExtension) NeedsHelperSpawn() bool { return true }

func (e *preOpenHelperExtension) OpenPreLockdown(ctx context.Context, env PreLockdownEnv) (BoundExtension, error) {
	if e.onOpen != nil {
		e.onOpen()
	}
	return e.conformanceExtension.OpenPreLockdown(ctx, env)
}

// ownershipProbeExtension is a helper-dependent extension whose bound Close
// observes the process lockdown reservation while its real helper is alive.
type ownershipProbeExtension struct {
	*conformanceExtension
	sb       *Sandbox
	closeErr error
	bound    *ownershipProbeBound
}

var _ HelperSpawnExtension = (*ownershipProbeExtension)(nil)

func (*ownershipProbeExtension) NeedsHelperSpawn() bool { return true }

func (e *ownershipProbeExtension) OpenPreLockdown(ctx context.Context, env PreLockdownEnv) (BoundExtension, error) {
	raw, err := e.conformanceExtension.OpenPreLockdown(ctx, env)
	if err != nil {
		return nil, err
	}
	e.bound = &ownershipProbeBound{conformanceBound: raw.(*conformanceBound), owner: e}
	return e.bound, nil
}

type ownershipProbeBound struct {
	*conformanceBound
	owner                  *ownershipProbeExtension
	ownedDuringClose       atomic.Bool
	helperAliveDuringClose atomic.Bool
}

func (*ownershipProbeBound) NeedsHelperSpawn() bool { return true }

func (b *ownershipProbeBound) Close(guestUnmapped bool) error {
	if b.owner != nil && b.owner.sb != nil && processLockdownOwnerForTest() == b.owner.sb {
		b.ownedDuringClose.Store(true)
	}
	if b.conformanceBound.helper != nil {
		select {
		case <-b.conformanceBound.helper.Done():
		default:
			b.helperAliveDuringClose.Store(true)
		}
	}
	_ = b.conformanceBound.Close(guestUnmapped)
	if b.owner != nil {
		return b.owner.closeErr
	}
	return nil
}

// spawnInOpenExtension is an unmarked extension that tries to spawn a helper
// from OpenPreLockdown.
type failAfterSpawnExtension struct {
	*conformanceExtension
	openErr error
}

var _ HelperSpawnExtension = (*failAfterSpawnExtension)(nil)

func (*failAfterSpawnExtension) NeedsHelperSpawn() bool { return true }

func (e *failAfterSpawnExtension) OpenPreLockdown(ctx context.Context, env PreLockdownEnv) (BoundExtension, error) {
	if _, err := e.conformanceExtension.OpenPreLockdown(ctx, env); err != nil {
		return nil, err
	}
	return nil, e.openErr
}

type spawnInOpenExtension struct {
	name string
}

func (e *spawnInOpenExtension) Name() string                 { return e.name }
func (e *spawnInOpenExtension) Validate(ValidationEnv) error { return nil }
func (e *spawnInOpenExtension) OpenPreLockdown(ctx context.Context, env PreLockdownEnv) (BoundExtension, error) {
	hp, err := env.SpawnHelper(ctx, HelperSpec{Name: e.name + "-helper", Path: "/bin/true"})
	if hp != nil {
		_ = hp.Close()
	}
	return nil, err
}

func TestHelperDependentExtensionReservationRejectsCompetingLockdown(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)
	baseApply, isLockedFn, _, applyCount := newFakeProcessLockdown()

	entered := make(chan struct{})
	release := make(chan struct{})
	releaseNow := closeOnce(release)
	t.Cleanup(releaseNow)
	ext := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{
			name:             "gpu-like",
			needsHelperSpawn: true,
			recvMsgFDs:       []int{42},
		},
		onOpen: func() {
			close(entered)
			<-release
		},
	}
	owner := &Sandbox{
		cfg:      Config{Extensions: []Extension{ext}},
		platName: "test",
	}
	openErr := make(chan error, 1)
	go func() { openErr <- owner.openExtensions(context.Background()) }()
	waitSignalForTest(t, entered, "owner OpenPreLockdown")

	if got := processLockdownOwnerForTest(); got != owner {
		t.Fatalf("processLockdownOwner = %p, want owner %p", got, owner)
	}
	if have := snapshotProcessGrantForTest(); have != nil {
		t.Fatalf("extLockdownRecvMsgFD = %v before owner lockdown, want nil", have)
	}

	// Both a plain competing sandbox and one with its own RecvMsgFD grant are
	// rejected immediately while the owner is still in OpenPreLockdown.
	competitors := []*Sandbox{
		{},
		makeTestSandboxWithExt("unrelated-fd", false, []int{99}),
	}
	for _, competitor := range competitors {
		done := make(chan error, 1)
		go func(sb *Sandbox) {
			_, err := sb.applyHostLockdownWith(baseApply, isLockedFn, func() error { return nil })
			done <- err
		}(competitor)
		if err := waitErrorForTest(t, done, "competing applyHostLockdown"); !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("competing applyHostLockdown err = %v, want ErrLockdownActive", err)
		}
	}
	if got := applyCount.Load(); got != 0 {
		t.Fatalf("competing applies installed lockdown %d times, want 0", got)
	}
	if have := snapshotProcessGrantForTest(); have != nil {
		t.Fatalf("competing apply published grants %v, want nil", have)
	}

	releaseNow()
	if err := waitErrorForTest(t, openErr, "owner openExtensions"); err != nil {
		t.Fatalf("owner openExtensions: %v", err)
	}
	if got := processLockdownOwnerForTest(); got != owner {
		t.Fatalf("owner reservation released before lockdown: owner = %p, want %p", got, owner)
	}

	competitor := makeTestSandboxWithExt("unrelated-after-open", false, []int{99})
	if _, err := competitor.applyHostLockdownWith(baseApply, isLockedFn, func() error { return nil }); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("competing apply after owner callback err = %v, want ErrLockdownActive", err)
	}

	requireOwnerLockdownResult(t, owner, competitor, applyCount, baseApply, isLockedFn)
	_ = owner.Close()
	_ = competitor.Close()
}

func requireOwnerLockdownResult(
	t *testing.T,
	owner, competitor *Sandbox,
	applyCount *atomic.Int32,
	baseApply func(hostlockdown.Options) (hostlockdown.Status, error),
	isLockedFn func() bool,
) {
	t.Helper()
	if _, err := owner.applyHostLockdownWith(baseApply, isLockedFn, func() error { return nil }); err != nil {
		t.Fatalf("owner applyHostLockdown: %v", err)
	}
	if got := applyCount.Load(); got != 1 {
		t.Fatalf("owner apply installed lockdown %d times, want 1", got)
	}
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("owner reservation still held after successful lockdown: %p", got)
	}
	if !extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: []int{42}}, deviceGrants{}) {
		t.Fatal("owner RecvMsgFD 42 was not recorded")
	}
	if extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: []int{99}}, deviceGrants{}) {
		t.Fatal("unrelated competitor RecvMsgFD 99 was recorded")
	}
	if _, err := competitor.applyHostLockdownWith(baseApply, isLockedFn, func() error { return nil }); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("post-lockdown unrelated apply err = %v, want ErrLockdownActive", err)
	}
	if _, err := (&Sandbox{}).applyHostLockdownWith(baseApply, isLockedFn, func() error { return nil }); err != nil {
		t.Fatalf("post-lockdown plain sandbox apply err = %v, want nil", err)
	}
}

func snapshotProcessGrantForTest() map[int]struct{} {
	extLockdownMu.Lock()
	defer extLockdownMu.Unlock()
	return extLockdownRecvMsgFD
}

func TestHelperDependentExtensionRejectsWhenApplyInFlight(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)
	baseApply, isLockedFn, _, applyCount := newFakeProcessLockdown()

	entered := make(chan struct{})
	release := make(chan struct{})
	releaseNow := closeOnce(release)
	t.Cleanup(releaseNow)
	var enteredOnce sync.Once
	slowApply := func(opts hostlockdown.Options) (hostlockdown.Status, error) {
		enteredOnce.Do(func() { close(entered) })
		<-release
		return baseApply(opts)
	}

	normal := &Sandbox{}
	normalDone := make(chan error, 1)
	go func() {
		_, err := normal.applyHostLockdownWith(slowApply, isLockedFn, func() error { return nil })
		normalDone <- err
	}()
	waitSignalForTest(t, entered, "in-flight apply")

	var opened atomic.Bool
	ext := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{name: "gpu-inflight"},
		onOpen:               func() { opened.Store(true) },
	}
	helperSB := &Sandbox{
		cfg:      Config{Extensions: []Extension{ext}},
		platName: "test",
	}
	done := make(chan error, 1)
	go func() { done <- helperSB.openExtensions(context.Background()) }()
	if err := waitErrorForTest(t, done, "helper-dependent openExtensions during in-flight apply"); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("openExtensions during in-flight apply err = %v, want ErrLockdownActive", err)
	}
	if opened.Load() {
		t.Fatal("OpenPreLockdown ran while a lockdown apply was in flight")
	}
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("failed reservation left owner %p, want nil", got)
	}
	if got := applyCount.Load(); got != 0 {
		t.Fatalf("in-flight apply completed %d times before release, want 0", got)
	}

	releaseNow()
	if err := waitErrorForTest(t, normalDone, "normal applyHostLockdown"); err != nil {
		t.Fatalf("normal applyHostLockdown: %v", err)
	}
	_ = helperSB.Close()
}

func TestHelperSpawnRejectsDuringInFlightApply(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)
	baseApply, isLockedFn, _, applyCount := newFakeProcessLockdown()

	entered := make(chan struct{})
	release := make(chan struct{})
	releaseNow := closeOnce(release)
	t.Cleanup(releaseNow)
	var enteredOnce sync.Once
	slowApply := func(opts hostlockdown.Options) (hostlockdown.Status, error) {
		enteredOnce.Do(func() { close(entered) })
		<-release
		return baseApply(opts)
	}

	normal := &Sandbox{}
	normalDone := make(chan error, 1)
	go func() {
		_, err := normal.applyHostLockdownWith(slowApply, isLockedFn, func() error { return nil })
		normalDone <- err
	}()
	waitSignalForTest(t, entered, "in-flight apply")

	spawnDone := make(chan error, 1)
	go func() {
		_, err := spawnHelperProcessOwned(context.Background(), &Sandbox{}, HelperSpec{Name: "blocked", Path: "/bin/true"})
		spawnDone <- err
	}()
	if err := waitErrorForTest(t, spawnDone, "helper spawn during in-flight apply"); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("helper spawn during in-flight apply err = %v, want ErrLockdownActive", err)
	}
	if got := applyCount.Load(); got != 0 {
		t.Fatalf("hostlockdown install count during in-flight apply = %d, want 0", got)
	}
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("helper spawn set owner %p, want nil", got)
	}

	releaseNow()
	if err := waitErrorForTest(t, normalDone, "normal applyHostLockdown"); err != nil {
		t.Fatalf("normal applyHostLockdown: %v", err)
	}
	if got := applyCount.Load(); got != 1 {
		t.Fatalf("hostlockdown install count = %d, want 1", got)
	}
}

func TestHelperDependentReservationRetainedThroughCloseTeardown(t *testing.T) {
	t.Run("platform_closes", func(t *testing.T) {
		testHelperDependentReservationThroughClose(t, nil)
	})
	t.Run("platform_close_fails", func(t *testing.T) {
		testHelperDependentReservationThroughClose(t, errors.New("platform close failed"))
	})
}

func testHelperDependentReservationThroughClose(t *testing.T, platErr error) {
	t.Helper()
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)
	closeErr := errors.New("extension close warning")
	ext := &ownershipProbeExtension{
		conformanceExtension: &conformanceExtension{
			name:             "gpu-close",
			needsHelperSpawn: true,
			spawnRealHelper:  true,
		},
		closeErr: closeErr,
	}
	sb := &Sandbox{
		cfg:      Config{Extensions: []Extension{ext}},
		platName: "test",
		plat:     &fakeClosePlatform{err: platErr},
	}
	ext.sb = sb
	if err := sb.openExtensions(context.Background()); err != nil {
		t.Fatalf("openExtensions: %v", err)
	}
	bound := ext.bound
	if bound == nil || bound.conformanceBound.helper == nil || bound.conformanceBound.helper.PID() <= 0 {
		t.Fatalf("pre-lockdown helper was not spawned: bound=%+v", bound)
	}
	t.Cleanup(func() { _ = bound.conformanceBound.helper.Close() })
	if got := processLockdownOwnerForTest(); got != sb {
		t.Fatalf("processLockdownOwner = %p, want %p", got, sb)
	}

	baseApply, isLockedFn, _, applyCount := newFakeProcessLockdown()
	if _, err := (&Sandbox{}).applyHostLockdownWith(baseApply, isLockedFn, func() error { return nil }); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("competing apply while owner unconfined err = %v, want ErrLockdownActive", err)
	}

	err := sb.Close()
	if !errors.Is(err, closeErr) || (platErr != nil && !errors.Is(err, platErr)) {
		t.Fatalf("Close err = %v, want extension error %v and platform error %v", err, closeErr, platErr)
	}
	if !bound.ownedDuringClose.Load() {
		t.Fatal("process lockdown reservation released before extension Close")
	}
	if !bound.helperAliveDuringClose.Load() {
		t.Fatal("helper process already closed before extension Close")
	}
	waitHelperExitForTest(t, bound.conformanceBound.helper, "bound helper after Close")
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("reservation held after complete teardown: owner = %p", got)
	}
	if got := applyCount.Load(); got != 0 {
		t.Fatalf("competing apply ran %d times, want 0", got)
	}
	next := &Sandbox{}
	if err := next.reserveProcessLockdownOwnership(); err != nil {
		t.Fatalf("reserve after terminal Close: %v", err)
	}
	next.releaseProcessLockdownOwnership()
}

func TestHelperDependentOwnershipRetainedOnRetryableClose(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)
	ext := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{name: "gpu-timeout", needsHelperSpawn: true},
	}
	readyCh := make(chan struct{})
	close(readyCh)
	runDone := make(chan struct{})
	sb := &Sandbox{
		cfg:            Config{Extensions: []Extension{ext}},
		platName:       "test",
		kernelReady:    readyCh,
		runDone:        runDone,
		runStarted:     true,
		extStopTimeout: 20 * time.Millisecond,
	}
	if err := sb.openExtensions(context.Background()); err != nil {
		t.Fatalf("openExtensions: %v", err)
	}
	if got := processLockdownOwnerForTest(); got != sb {
		t.Fatalf("processLockdownOwner = %p, want %p", got, sb)
	}

	err := sb.Close()
	if err == nil || !strings.Contains(err.Error(), "did not exit within") {
		t.Fatalf("first Close err = %v, want timeout", err)
	}
	if got := processLockdownOwnerForTest(); got != sb {
		t.Fatalf("retryable Close released reservation early: owner = %p, want %p", got, sb)
	}

	close(runDone)
	if err := sb.Close(); err != nil {
		t.Fatalf("retry Close: %v", err)
	}
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("retry Close left owner %p, want nil", got)
	}
}

func TestNewHelperDependentExtensionRejectsWhileAnotherOwnerHeld(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)

	entered := make(chan struct{})
	release := make(chan struct{})
	releaseNow := closeOnce(release)
	t.Cleanup(releaseNow)
	ownerExt := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{name: "gpu-owner", needsHelperSpawn: true},
		onOpen: func() {
			close(entered)
			<-release
		},
	}
	owner := &Sandbox{
		cfg:      Config{Extensions: []Extension{ownerExt}},
		platName: "test",
	}
	openErr := make(chan error, 1)
	go func() { openErr <- owner.openExtensions(context.Background()) }()
	waitSignalForTest(t, entered, "owner OpenPreLockdown")

	var opened atomic.Bool
	otherExt := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{name: "gpu-other", needsHelperSpawn: true},
		onOpen:               func() { opened.Store(true) },
	}
	_, err := New(context.Background(), Config{
		NetworkMode:         NetModeNone,
		DisableHostLockdown: true,
		Extensions:          []Extension{otherExt},
	})
	if !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("New with helper-dependent extension under owner err = %v, want ErrLockdownActive", err)
	}
	if opened.Load() {
		t.Fatal("New called OpenPreLockdown while another sandbox owned lockdown")
	}

	releaseNow()
	if err := waitErrorForTest(t, openErr, "owner openExtensions"); err != nil {
		t.Fatalf("owner openExtensions: %v", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatalf("owner.Close: %v", err)
	}
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("owner.Close left owner %p, want nil", got)
	}
}

func TestHelperSpawnAdmissionBlocksUnrelatedSandbox(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)

	entered := make(chan struct{})
	release := make(chan struct{})
	releaseNow := closeOnce(release)
	t.Cleanup(releaseNow)
	ownerExt := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{name: "gpu-owner", needsHelperSpawn: true},
		onOpen: func() {
			close(entered)
			<-release
		},
	}
	owner := &Sandbox{
		cfg:      Config{Extensions: []Extension{ownerExt}},
		platName: "test",
	}
	openErr := make(chan error, 1)
	go func() { openErr <- owner.openExtensions(context.Background()) }()
	waitSignalForTest(t, entered, "owner OpenPreLockdown")

	if _, err := spawnHelperProcess(context.Background(), HelperSpec{Name: "direct", Path: "/bin/true"}); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("direct spawnHelperProcess while another owner held err = %v, want ErrLockdownActive", err)
	}
	other := &Sandbox{
		cfg:      Config{Extensions: []Extension{&spawnInOpenExtension{name: "unmarked"}}},
		platName: "test",
	}
	if _, err := spawnHelperProcessOwned(context.Background(), other, HelperSpec{Name: "owned", Path: "/bin/true"}); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("spawnHelperProcessOwned for unrelated sandbox err = %v, want ErrLockdownActive", err)
	}
	if err := other.openExtensions(context.Background()); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("unmarked extension spawn during reservation err = %v, want ErrLockdownActive", err)
	}
	other.mu.Lock()
	helpers := len(other.extHelpers)
	other.mu.Unlock()
	if helpers != 0 {
		t.Fatalf("unrelated sandbox recorded %d helpers, want 0", helpers)
	}

	releaseNow()
	if err := waitErrorForTest(t, openErr, "owner openExtensions"); err != nil {
		t.Fatalf("owner openExtensions: %v", err)
	}
	_ = owner.Close()
	_ = other.Close()
}

func TestOwnerApplyBlocksCompetingApplyWithoutWaiting(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)
	baseApply, isLockedFn, _, applyCount := newFakeProcessLockdown()

	ext := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{name: "gpu-apply", needsHelperSpawn: true},
	}
	owner := &Sandbox{
		cfg:      Config{Extensions: []Extension{ext}},
		platName: "test",
	}
	if err := owner.openExtensions(context.Background()); err != nil {
		t.Fatalf("owner openExtensions: %v", err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	releaseNow := closeOnce(release)
	t.Cleanup(releaseNow)
	var enteredOnce sync.Once
	slowApply := func(opts hostlockdown.Options) (hostlockdown.Status, error) {
		enteredOnce.Do(func() { close(entered) })
		<-release
		return baseApply(opts)
	}
	ownerDone := make(chan error, 1)
	go func() {
		_, err := owner.applyHostLockdownWith(slowApply, isLockedFn, func() error { return nil })
		ownerDone <- err
	}()
	waitSignalForTest(t, entered, "owner apply")

	competitor := &Sandbox{}
	competitorDone := make(chan error, 1)
	go func() {
		_, err := competitor.applyHostLockdownWith(baseApply, isLockedFn, func() error { return nil })
		competitorDone <- err
	}()
	if err := waitErrorForTest(t, competitorDone, "competing apply during owner apply"); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("competing apply during owner apply err = %v, want ErrLockdownActive", err)
	}
	releaseNow()
	if err := waitErrorForTest(t, ownerDone, "owner applyHostLockdown"); err != nil {
		t.Fatalf("owner applyHostLockdown: %v", err)
	}
	if got := applyCount.Load(); got != 1 {
		t.Fatalf("lockdown install count = %d, want 1", got)
	}
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("owner reservation held after apply: %p", got)
	}
	_ = owner.Close()
}

func TestFailedExtensionStartupPlatformCloseJoinsHelperAndReleasesOwnership(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)
	startupErr := errors.New("extension startup failed")
	platformErr := errors.New("platform close failed")
	ext := &failAfterSpawnExtension{
		conformanceExtension: &conformanceExtension{
			name:             "failed-startup",
			needsHelperSpawn: true,
			spawnRealHelper:  true,
		},
		openErr: startupErr,
	}
	plat := &fakeClosePlatform{err: platformErr}
	sb := &Sandbox{
		cfg:      Config{Extensions: []Extension{ext}},
		platName: "test",
		plat:     plat,
	}
	if err := sb.openExtensions(context.Background()); !errors.Is(err, startupErr) {
		t.Fatalf("openExtensions err = %v, want %v", err, startupErr)
	}
	if hasUserExtension(sb.boundExts) {
		t.Fatal("failed extension startup bound a user extension")
	}
	sb.mu.Lock()
	helpers := append([]*HelperProcess(nil), sb.extHelpers...)
	importer := sb.shmImporter
	sb.mu.Unlock()
	if len(helpers) != 1 || helpers[0] == nil || helpers[0].PID() <= 0 {
		t.Fatalf("spawned helpers = %+v, want one live helper", helpers)
	}
	helper := helpers[0]
	t.Cleanup(func() { _ = helper.Close() })
	if got := processLockdownOwnerForTest(); got != sb {
		t.Fatalf("processLockdownOwner = %p, want %p", got, sb)
	}

	err := sb.Close()
	if !errors.Is(err, platformErr) {
		t.Fatalf("Close err = %v, want platform error %v", err, platformErr)
	}
	waitHelperExitForTest(t, helper, "failed-startup helper")
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("reservation held after terminal legacy Close: owner = %p", got)
	}
	if sb.plat != plat {
		t.Fatalf("terminal platform close error released platform resource: plat = %v", sb.plat)
	}
	if importer == nil || sb.shmImporter != importer {
		t.Fatalf("terminal platform close error released importer resource: got %v, want %v", sb.shmImporter, importer)
	}
}

func TestHelperDependentOwnershipRetainedAfterApplyFailure(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)
	failErr := errors.New("probe failed")
	failingApply := func(hostlockdown.Options) (hostlockdown.Status, error) {
		return hostlockdown.Status{}, failErr
	}
	ext := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{name: "gpu-fail", needsHelperSpawn: true},
	}
	owner := &Sandbox{
		cfg:      Config{Extensions: []Extension{ext}},
		platName: "test",
	}
	if err := owner.openExtensions(context.Background()); err != nil {
		t.Fatalf("owner openExtensions: %v", err)
	}
	if _, err := owner.applyHostLockdownWith(failingApply, func() bool { return false }, func() error { return nil }); !errors.Is(err, failErr) {
		t.Fatalf("owner failing apply err = %v, want %v", err, failErr)
	}
	if got := processLockdownOwnerForTest(); got != owner {
		t.Fatalf("failed owner apply released reservation: owner = %p, want %p", got, owner)
	}
	if _, err := (&Sandbox{}).applyHostLockdownWith(failingApply, func() bool { return false }, func() error { return nil }); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("competing apply after owner failure err = %v, want ErrLockdownActive", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatalf("owner.Close: %v", err)
	}
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("owner.Close left reservation %p, want nil", got)
	}
}
