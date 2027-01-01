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

package iouring

import (
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/nsfs"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/kernel/ipc"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func TestIdentityLimitsAreScopedToKernel(t *testing.T) {
	ctxA, kA, _, _ := newTestEnv(t, "iouring-idlim-a")
	ctxB, kB, _, _ := newTestEnv(t, "iouring-idlim-b")

	if err := SetLimits(kA, Limits{MaxPersonalitiesPerRing: -1}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("SetLimits(negative MaxPersonalitiesPerRing) = %v, want EINVAL", err)
	}
	if err := SetLimits(kA, Limits{MaxRegisteredRingFDs: -1}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("SetLimits(negative MaxRegisteredRingFDs) = %v, want EINVAL", err)
	}
	if err := SetLimits(kA, Limits{
		MaxPersonalitiesPerRing: 2,
		MaxRegisteredRingFDs:    3,
	}); err != nil {
		t.Fatalf("SetLimits(kA): %v", err)
	}

	limA := LimitsOf(kA)
	limB := LimitsOf(kB)
	if limA.MaxPersonalitiesPerRing != 2 || limA.MaxRegisteredRingFDs != 3 {
		t.Fatalf("kA limits = %+v, want personalities=2 ringFDs=3", limA)
	}
	if limB.MaxPersonalitiesPerRing != math.MaxUint16 || limB.MaxRegisteredRingFDs != defaultMaxRegisteredRingFDs {
		t.Fatalf("kB limits = %+v, want defaults (%d, %d)", limB, math.MaxUint16, defaultMaxRegisteredRingFDs)
	}

	var pA, pB linux.IOUringParams
	fdA, err := New(ctxA, 4, &pA)
	if err != nil {
		t.Fatalf("New(kA): %v", err)
	}
	defer fdA.DecRef(ctxA)
	rA, _ := FromFile(fdA)

	fdB, err := New(ctxB, 4, &pB)
	if err != nil {
		t.Fatalf("New(kB): %v", err)
	}
	defer fdB.DecRef(ctxB)
	rB, _ := FromFile(fdB)

	if got := rA.registry.maxPersonalitiesLimit(); got != 2 {
		t.Errorf("rA maxPersonalitiesLimit = %d, want 2", got)
	}
	if got := rB.registry.maxPersonalitiesLimit(); got != math.MaxUint16 {
		t.Errorf("rB maxPersonalitiesLimit = %d, want %d", got, math.MaxUint16)
	}
	if got := rA.registry.maxRegisteredRingFDsLimit(); got != 3 {
		t.Errorf("rA maxRegisteredRingFDsLimit = %d, want 3", got)
	}
	if got := rB.registry.maxRegisteredRingFDsLimit(); got != defaultMaxRegisteredRingFDs {
		t.Errorf("rB maxRegisteredRingFDsLimit = %d, want %d", got, defaultMaxRegisteredRingFDs)
	}
}

// TestSandboxMaxPersonalitiesEnforcedAndIsolated verifies MN-3: sandbox-wide
// MaxPersonalities caps personality allocations across all rings in one Kernel,
// releases accounting on unregister and Ring.Release, and never leaks across
// concurrent sandboxes.
func TestSandboxMaxPersonalitiesEnforcedAndIsolated(t *testing.T) {
	ctxA, kA, _, _ := newTestEnv(t, "iouring-pers-a")
	ctxB, kB, _, _ := newTestEnv(t, "iouring-pers-b")

	if err := SetLimits(kA, Limits{MaxPersonalities: -1}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("SetLimits(negative MaxPersonalities) = %v, want EINVAL", err)
	}
	if err := SetLimits(kA, Limits{MaxPersonalities: 2}); err != nil {
		t.Fatalf("SetLimits(kA): %v", err)
	}
	if err := SetLimits(kB, Limits{MaxPersonalities: 2}); err != nil {
		t.Fatalf("SetLimits(kB): %v", err)
	}

	var p linux.IOUringParams
	fdA1, err := New(ctxA, 4, &p)
	if err != nil {
		t.Fatalf("New(A1): %v", err)
	}
	rA1, _ := FromFile(fdA1)

	fdA2, err := New(ctxA, 4, &p)
	if err != nil {
		fdA1.DecRef(ctxA)
		t.Fatalf("New(A2): %v", err)
	}
	rA2, _ := FromFile(fdA2)

	fdB, err := New(ctxB, 4, &p)
	if err != nil {
		fdA1.DecRef(ctxA)
		fdA2.DecRef(ctxA)
		t.Fatalf("New(B): %v", err)
	}
	defer fdB.DecRef(ctxB)
	rB, _ := FromFile(fdB)

	// Fill sandbox A's MaxPersonalities=2 across two distinct rings.
	if err := rA1.registry.tryReservePersonality(); err != nil {
		t.Fatalf("A1 reserve 1: %v", err)
	}
	rA1.tableMu.Lock()
	rA1.personalities.entries = map[uint16]*auth.Credentials{1: auth.NewRootCredentials(kA.RootUserNamespace())}
	rA1.tableMu.Unlock()

	if err := rA2.registry.tryReservePersonality(); err != nil {
		t.Fatalf("A2 reserve 2: %v", err)
	}
	rA2.tableMu.Lock()
	rA2.personalities.entries = map[uint16]*auth.Credentials{1: auth.NewRootCredentials(kA.RootUserNamespace())}
	rA2.tableMu.Unlock()

	// Third personality in sandbox A fails with ENOMEM.
	if err := rA2.registry.tryReservePersonality(); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("sandbox A 3rd personality err = %v, want ENOMEM", err)
	}

	// Sandbox B remains completely isolated and can still reserve 2 slots.
	if err := rB.registry.tryReservePersonality(); err != nil {
		t.Fatalf("sandbox B reserve 1: %v", err)
	}
	if err := rB.registry.tryReservePersonality(); err != nil {
		t.Fatalf("sandbox B reserve 2: %v", err)
	}
	if got := rB.registry.personalityCount(); got != 2 {
		t.Fatalf("sandbox B personalityCount = %d, want 2", got)
	}
	rB.registry.releasePersonalitiesN(2)

	// Unregistering one personality on A1 frees one slot in sandbox A.
	if _, err := rA1.unregisterPersonality(nil, 0, 1); err != nil {
		t.Fatalf("unregisterPersonality(A1, 1): %v", err)
	}
	if got := rA1.registry.personalityCount(); got != 1 {
		t.Fatalf("sandbox A personalityCount after unregister = %d, want 1", got)
	}

	// Releasing A1 and A2 drops sandbox A personalityCount back to 0.
	fdA1.DecRef(ctxA)
	fdA2.DecRef(ctxA)
	if got := registryFor(kA).personalityCount(); got != 0 {
		t.Fatalf("sandbox A personalityCount after Release = %d, want 0", got)
	}
}

func TestRestrictionsParsingAndMatching(t *testing.T) {
	badCases := []struct {
		name    string
		entries []linux.IOUringRestriction
	}{
		{
			name:    "unknown opcode",
			entries: []linux.IOUringRestriction{{Opcode: linux.IORING_RESTRICTION_LAST}},
		},
		{
			name:    "register op out of range",
			entries: []linux.IOUringRestriction{{Opcode: linux.IORING_RESTRICTION_REGISTER_OP, OpOrFlags: uint8(ioRingRegisterLast)}},
		},
		{
			name:    "sqe op out of range",
			entries: []linux.IOUringRestriction{{Opcode: linux.IORING_RESTRICTION_SQE_OP, OpOrFlags: linux.IORING_OP_LAST}},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseRestrictions(tc.entries); !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("parseRestrictions(%s) = %v, want EINVAL", tc.name, err)
			}
		})
	}

	// Nonzero Resv and Resv2 are both ignored by Linux v6.12
	// io_uring/register.c:133-162 (io_register_restrictions), and repeated
	// SQE_FLAGS_ALLOWED / SQE_FLAGS_REQUIRED entries assign (last wins).
	lastWins, err := parseRestrictions([]linux.IOUringRestriction{
		{Opcode: linux.IORING_RESTRICTION_SQE_OP, OpOrFlags: linux.IORING_OP_NOP, Resv: 0x5a, Resv2: [3]uint32{1, 2, 3}},
		{Opcode: linux.IORING_RESTRICTION_SQE_FLAGS_ALLOWED, OpOrFlags: linux.IOSQE_ASYNC},
		{Opcode: linux.IORING_RESTRICTION_SQE_FLAGS_ALLOWED, OpOrFlags: linux.IOSQE_IO_LINK},
		{Opcode: linux.IORING_RESTRICTION_SQE_FLAGS_REQUIRED, OpOrFlags: linux.IOSQE_IO_DRAIN},
		{Opcode: linux.IORING_RESTRICTION_SQE_FLAGS_REQUIRED, OpOrFlags: linux.IOSQE_FIXED_FILE},
	})
	if err != nil {
		t.Fatalf("parseRestrictions(nonzero resv/resv2 + last wins): %v", err)
	}
	if lastWins.sqeFlagsAllowed != linux.IOSQE_IO_LINK || lastWins.sqeFlagsRequired != linux.IOSQE_FIXED_FILE {
		t.Fatalf("last-wins flags = (allowed=%#x required=%#x), want (%#x, %#x)",
			lastWins.sqeFlagsAllowed, lastWins.sqeFlagsRequired, linux.IOSQE_IO_LINK, linux.IOSQE_FIXED_FILE)
	}

	// Empty list installs a deny-all allowlist.
	denyAll, err := parseRestrictions(nil)
	if err != nil {
		t.Fatalf("parseRestrictions(empty): %v", err)
	}
	if err := denyAll.allowRegisterOp(linux.IORING_REGISTER_PROBE); !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Errorf("denyAll allowRegisterOp(PROBE) = %v, want EACCES", err)
	}
	if err := denyAll.allowRegisterOp(ioRingRegisterLast); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("denyAll allowRegisterOp(LAST) = %v, want EINVAL", err)
	}
	if denyAll.allowSQE(linux.IORING_OP_NOP, 0) {
		t.Errorf("denyAll allowSQE(NOP, 0) = true, want false")
	}

	// Allowlist with register op, SQE op, allowed flag, and required flag.
	res, err := parseRestrictions([]linux.IOUringRestriction{
		{Opcode: linux.IORING_RESTRICTION_REGISTER_OP, OpOrFlags: linux.IORING_REGISTER_PROBE},
		{Opcode: linux.IORING_RESTRICTION_SQE_OP, OpOrFlags: linux.IORING_OP_NOP},
		{Opcode: linux.IORING_RESTRICTION_SQE_FLAGS_ALLOWED, OpOrFlags: linux.IOSQE_IO_LINK},
		{Opcode: linux.IORING_RESTRICTION_SQE_FLAGS_REQUIRED, OpOrFlags: linux.IOSQE_FIXED_FILE},
	})
	if err != nil {
		t.Fatalf("parseRestrictions(valid): %v", err)
	}
	if err := res.allowRegisterOp(linux.IORING_REGISTER_PROBE); err != nil {
		t.Errorf("allowRegisterOp(PROBE) = %v, want nil", err)
	}
	if err := res.allowRegisterOp(linux.IORING_REGISTER_PERSONALITY); !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Errorf("allowRegisterOp(PERSONALITY) = %v, want EACCES", err)
	}
	if !res.allowSQE(linux.IORING_OP_NOP, linux.IOSQE_FIXED_FILE) {
		t.Errorf("allowSQE(NOP, FIXED_FILE) = false, want true")
	}
	if !res.allowSQE(linux.IORING_OP_NOP, linux.IOSQE_FIXED_FILE|linux.IOSQE_IO_LINK) {
		t.Errorf("allowSQE(NOP, FIXED_FILE|IO_LINK) = false, want true")
	}
	if res.allowSQE(linux.IORING_OP_NOP, 0) {
		t.Errorf("allowSQE(NOP, missing required flag) = true, want false")
	}
	if res.allowSQE(linux.IORING_OP_NOP, linux.IOSQE_FIXED_FILE|linux.IOSQE_ASYNC) {
		t.Errorf("allowSQE(NOP, disallowed flag ASYNC) = true, want false")
	}
	if res.allowSQE(linux.IORING_OP_READ, linux.IOSQE_FIXED_FILE) {
		t.Errorf("allowSQE(disallowed op READ) = true, want false")
	}
}

func TestRingWorkerCapEnforcesConcurrencyAndFIFO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, _, _, _ := newTestEnv(t, "iouring-iowq-cap")
		var params linux.IOUringParams
		rfd, err := New(ctx, 4, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)

		// Query default caps without modifying them.
		vals := [2]uint32{0, 0}
		if ready := r.workerCap.update(&vals, 8, r.registry.workers); len(ready) != 0 {
			t.Fatalf("initial query returned %d ready items, want 0", len(ready))
		}
		if vals != [2]uint32{8, 8} {
			t.Fatalf("default caps = %v, want [8 8]", vals)
		}

		// Clamp bound to 1, verify clamping above sandboxMax. Linux returns the
		// previous effective limits on set; a subsequent query returns the new caps.
		clampVals := [2]uint32{1, 100}
		r.workerCap.update(&clampVals, 8, r.registry.workers)
		if clampVals != [2]uint32{8, 8} {
			t.Fatalf("previous caps on set = %v, want [8 8]", clampVals)
		}
		queryVals := [2]uint32{0, 0}
		r.workerCap.update(&queryVals, 8, r.registry.workers)
		if queryVals != [2]uint32{1, 8} {
			t.Fatalf("clamped caps after set = %v, want [1 8]", queryVals)
		}

		gate1 := make(chan struct{})
		gate2 := make(chan struct{})
		var (
			mu       sync.Mutex
			order    []int
			active   atomic.Int32
			maxSeen  atomic.Int32
			done     sync.WaitGroup
			started1 = make(chan struct{})
			started2 = make(chan struct{})
		)
		recordStart := func(id int) {
			cur := active.Add(1)
			for {
				prev := maxSeen.Load()
				if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
					break
				}
			}
			mu.Lock()
			order = append(order, id)
			mu.Unlock()
		}

		newWorkReq := func(fn func()) *Request {
			req := &Request{
				ring:        r,
				skipSuccess: true,
				desc: OpDesc{
					Class: ClassWorker,
					Issue: func(*IssueContext, *Request) Result {
						fn()
						return Result{}
					},
				},
			}
			req.state.Store(reqQueued)
			return req
		}

		done.Add(3)
		r.submitWorker(newWorkReq(func() {
			defer done.Done()
			recordStart(1)
			close(started1)
			<-gate1
			active.Add(-1)
		}))
		r.submitWorker(newWorkReq(func() {
			defer done.Done()
			recordStart(2)
			close(started2)
			<-gate2
			active.Add(-1)
		}))
		r.submitWorker(newWorkReq(func() {
			defer done.Done()
			recordStart(3)
			active.Add(-1)
		}))

		<-started1
		synctest.Wait()
		if got := active.Load(); got != 1 {
			t.Fatalf("active workers with bound cap 1 = %d, want 1", got)
		}
		if got := maxSeen.Load(); got != 1 {
			t.Fatalf("max concurrent workers before raise = %d, want 1", got)
		}

		// Raising cap to 2 immediately dispatches queued item 2 while item 1 runs,
		// returning the previous limits [1 8].
		raiseVals := [2]uint32{2, 0}
		ready := r.workerCap.update(&raiseVals, 8, r.registry.workers)
		if raiseVals != [2]uint32{1, 8} {
			t.Fatalf("previous caps on raise = %v, want [1 8]", raiseVals)
		}
		for _, req := range ready {
			r.registry.workers.submit(req)
		}
		<-started2
		synctest.Wait()
		if got := active.Load(); got != 2 {
			t.Fatalf("active workers after cap raised to 2 = %d, want 2", got)
		}

		close(gate1)
		close(gate2)
		done.Wait()
		waitWorkersIdle(r.registry)

		mu.Lock()
		gotOrder := slices.Clone(order)
		mu.Unlock()
		if !slices.Equal(gotOrder, []int{1, 2, 3}) {
			t.Fatalf("worker start order = %v, want [1 2 3]", gotOrder)
		}
	})
}

func TestValidateCPUMask(t *testing.T) {
	if _, err := validateCPUMask(nil, 4); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("nil mask = %v, want EINVAL", err)
	}
	if _, err := validateCPUMask([]byte{0x00}, 4); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("zero mask = %v, want EINVAL", err)
	}
	if _, err := validateCPUMask([]byte{0x10}, 4); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("offline-only bit 4 for 4 CPUs = %v, want EINVAL", err)
	}
	mask, err := validateCPUMask([]byte{0xff, 0xff}, 4)
	if err != nil {
		t.Fatalf("valid mask failed: %v", err)
	}
	if !slices.Equal(mask, []byte{0x0f}) {
		t.Errorf("trimmed mask = %x, want [0f]", mask)
	}
}

func TestConcurrentPersonalityAndWorkerCapRace(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-id-race")
	var params linux.IOUringParams
	rfd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)

	userNS := auth.NewRootUserNamespace()
	credsA := auth.NewRootCredentials(userNS)
	credsB := auth.NewAnonymousCredentials()

	r.tableMu.Lock()
	r.personalities.entries = map[uint16]*auth.Credentials{
		1: credsA,
		2: credsB,
	}
	r.personalities.nextID = 3
	r.tableMu.Unlock()

	var wg sync.WaitGroup
	for i := range 4 {
		id := uint16(1 + i%2)
		wg.Go(func() {
			for range 50 {
				_, _ = r.lookupPersonality(id)
			}
		})
	}

	wg.Go(func() {
		for i := range 20 {
			vals := [2]uint32{uint32(1 + i%3), 0}
			ready := r.workerCap.update(&vals, 8, r.registry.workers)
			for _, req := range ready {
				r.registry.workers.submit(req)
			}
		}
	})

	var workDone sync.WaitGroup
	for range 16 {
		workDone.Add(1)
		req := &Request{
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Class: ClassWorker,
				Issue: func(*IssueContext, *Request) Result {
					workDone.Done()
					return Result{}
				},
			},
		}
		req.state.Store(reqQueued)
		r.submitWorker(req)
	}
	workDone.Wait()
	wg.Wait()
	// Issue returns before the worker finalizes the request, and these
	// synthetic requests are not on Ring.inflight, so Release would not wait.
	waitWorkersIdle(r.registry)
}

// TestWorkerContextFailsClosedForMissingIdentity verifies BL-1: a workerContext
// backed by Kernel.SupervisorContext never leaks supervisor credentials, global
// init root/cwd/mount namespace, root PID/UTS/IPC/net namespaces, unlimited
// limits, or supervisor ptrace permission when capturedIdentity lacks them.
func TestWorkerContextFailsClosedForMissingIdentity(t *testing.T) {
	_, k, _, _ := newTestEnv(t, "iouring-worker-fail-closed")
	w := newWorkerContext(&capturedIdentity{k: k})

	if got := auth.CredentialsOrNilFromContext(w); got != nil {
		t.Fatalf("CredentialsOrNilFromContext = %v, want nil", got)
	}
	if got := auth.CredentialsFromContext(w); got == nil || got.EffectiveKUID == auth.RootKUID || got.EffectiveCaps != 0 {
		t.Fatalf("CredentialsFromContext = %+v, want unprivileged anonymous credentials", got)
	}
	if got := vfs.RootFromContext(w); got.Ok() {
		got.DecRef(w)
		t.Fatalf("RootFromContext = %v, want invalid VirtualDentry", got)
	}
	if got := vfs.WorkingDirectoryFromContext(w); got.Ok() {
		got.DecRef(w)
		t.Fatalf("WorkingDirectoryFromContext = %v, want invalid VirtualDentry", got)
	}
	if got := vfs.MountNamespaceFromContext(w); got != nil {
		got.DecRef(w)
		t.Fatalf("MountNamespaceFromContext = %v, want nil", got)
	}
	if got := limits.FromContext(w); got != nil {
		t.Fatalf("limits.FromContext = %v, want nil", got)
	}
	if got := kernel.PIDNamespaceFromContext(w); got != nil {
		t.Fatalf("PIDNamespaceFromContext = %v, want nil", got)
	}
	if got := w.Value(kernel.CtxUTSNamespace); got != nil {
		t.Fatalf("CtxUTSNamespace = %v, want nil", got)
	}
	if got := w.Value(ipc.CtxIPCNamespace); got != nil {
		t.Fatalf("CtxIPCNamespace = %v, want nil", got)
	}
	if ns, bound := inet.NamespaceFromContext(w); !bound || ns != nil {
		t.Fatalf("missing worker identity: got (%p, %t), want (nil, true)", ns, bound)
	}
	if got := w.Value(inet.CtxStack); got != nil {
		t.Fatalf("inet.CtxStack = %v, want nil", got)
	}
	if fn, ok := w.Value(kernel.CtxCanTrace).(func(*kernel.Task, bool) bool); !ok || fn(nil, false) {
		t.Fatalf("CtxCanTrace allowed tracing or wrong type (ok=%v)", ok)
	}
	if got := w.Value(kernel.CtxTask); got != nil {
		t.Fatalf("CtxTask = %v, want nil", got)
	}
	if got := linux.SignalNoInfoFuncFromContext(w); got != nil {
		t.Fatal("SignalNoInfoFuncFromContext != nil, want nil")
	}
	if got := w.Value("unknown-custom-key"); got != nil {
		t.Fatalf("unknown key = %v, want nil", got)
	}

	// Non-identity sandbox-global infrastructure keys still resolve.
	if got := kernel.KernelFromContext(w); got != k {
		t.Fatalf("KernelFromContext = %p, want %p", got, k)
	}
	if got := pgalloc.MemoryFileFromContext(w); got == nil {
		t.Fatal("MemoryFileFromContext = nil, want kernel MemoryFile")
	}
}

// TestWorkerContextKeySweep queries workerContext.Value for every context key
// type covered by the off-task consumer sweep, asserting either the captured
// value or a documented nil / fail-closed value.
func TestWorkerContextKeySweep(t *testing.T) {
	ctx, k, mf, _ := newTestEnv(t, "iouring-worker-key-sweep")
	userNS := auth.NewRootUserNamespace()
	creds := auth.NewUserCredentials(1000, 1000, nil, &auth.TaskCapabilities{}, userNS)
	lim := limits.NewLimitSet()
	pidns := &kernel.PIDNamespace{}
	testStack := inet.NewTestStack()
	netns := inet.NewRootNamespace(testStack, nil, userNS)
	nsCtx := context.WithValue(ctx, ktime.CtxRealtimeClock, &ktime.SyntheticClock{})
	fs, err := nsfs.NewFilesystem(k.VFS())
	if err != nil {
		t.Fatal(err)
	}
	defer fs.DecRef(nsCtx)
	mnt := k.VFS().NewDisconnectedMount(fs, nil, &vfs.MountOptions{})
	defer mnt.DecRef(nsCtx)
	netns.SetInode(nsfs.NewInode(nsCtx, mnt, netns))
	defer netns.DecRef(nsCtx)

	emptyW := newWorkerContext(&capturedIdentity{k: k})
	cgroupns := &kernel.CgroupNamespace{}
	cgroupns.SetInode(nsfs.NewInode(nsCtx, mnt, cgroupns))
	defer cgroupns.DecRef(nsCtx)
	tg := &kernel.ThreadGroup{}
	thread := threadIdentityIn(tg)
	populatedW := newWorkerContext(&capturedIdentity{
		k:        k,
		tg:       tg,
		thread:   thread,
		pidns:    pidns,
		netns:    netns,
		cgroupns: cgroupns,
		creds:    creds,
		limits:   lim,
		memCgID:  42,
		tgid:     1234,
	})

	type keyCase struct {
		name      string
		key       any
		checkZero func(t *testing.T, v any)
		checkPop  func(t *testing.T, v any)
	}
	wantNil := func(t *testing.T, v any) {
		t.Helper()
		if v != nil {
			t.Fatalf("got %v (%T), want nil", v, v)
		}
	}
	wantNoThread := func(t *testing.T, v any) {
		t.Helper()
		if id, ok := v.(kernel.ThreadIdentity); !ok || id.Ok() {
			t.Fatalf("got %v (%T), want an empty ThreadIdentity", v, v)
		}
	}
	cases := []keyCase{
		{
			name:      "auth.CtxCredentials",
			key:       auth.CtxCredentials,
			checkZero: wantNil,
			checkPop: func(t *testing.T, v any) {
				if v != creds {
					t.Fatalf("got %v, want captured creds %p", v, creds)
				}
			},
		},
		{
			name: "auth.CtxThreadGroupID",
			key:  auth.CtxThreadGroupID,
			checkZero: func(t *testing.T, v any) {
				if got, ok := v.(int32); !ok || got != 0 {
					t.Fatalf("got %v (%T), want int32(0)", v, v)
				}
			},
			checkPop: func(t *testing.T, v any) {
				if got, ok := v.(int32); !ok || got != 1234 {
					t.Fatalf("got %v (%T), want int32(1234)", v, v)
				}
			},
		},
		{
			name:      "limits.CtxLimits",
			key:       limits.CtxLimits,
			checkZero: wantNil,
			checkPop: func(t *testing.T, v any) {
				if v != lim {
					t.Fatalf("got %v, want captured limits %p", v, lim)
				}
			},
		},
		{
			name: "pgalloc.CtxMemoryCgroupID",
			key:  pgalloc.CtxMemoryCgroupID,
			checkZero: func(t *testing.T, v any) {
				if got, ok := v.(uint32); !ok || got != 0 {
					t.Fatalf("got %v (%T), want uint32(0)", v, v)
				}
			},
			checkPop: func(t *testing.T, v any) {
				if got, ok := v.(uint32); !ok || got != 42 {
					t.Fatalf("got %v (%T), want uint32(42)", v, v)
				}
			},
		},
		{
			name: "pgalloc.CtxMemoryFile",
			key:  pgalloc.CtxMemoryFile,
			checkZero: func(t *testing.T, v any) {
				if v != mf {
					t.Fatalf("got %v, want mf %p", v, mf)
				}
			},
			checkPop: func(t *testing.T, v any) {
				if v != mf {
					t.Fatalf("got %v, want mf %p", v, mf)
				}
			},
		},
		{
			name:      "pgalloc.CtxMemoryFileMap",
			key:       pgalloc.CtxMemoryFileMap,
			checkZero: wantNil,
			checkPop:  wantNil,
		},
		{
			name: "vfs.CtxRoot",
			key:  vfs.CtxRoot,
			checkZero: func(t *testing.T, v any) {
				if vd, ok := v.(vfs.VirtualDentry); !ok || vd.Ok() {
					t.Fatalf("got %v (%T), want zero VirtualDentry", v, v)
				}
			},
			checkPop: func(t *testing.T, v any) {
				if vd, ok := v.(vfs.VirtualDentry); !ok || vd.Ok() {
					t.Fatalf("got %v (%T), want zero VirtualDentry when holdFS is false", v, v)
				}
			},
		},
		{
			name: "vfs.CtxWorkingDirectory",
			key:  vfs.CtxWorkingDirectory,
			checkZero: func(t *testing.T, v any) {
				if vd, ok := v.(vfs.VirtualDentry); !ok || vd.Ok() {
					t.Fatalf("got %v (%T), want zero VirtualDentry", v, v)
				}
			},
			checkPop: func(t *testing.T, v any) {
				if vd, ok := v.(vfs.VirtualDentry); !ok || vd.Ok() {
					t.Fatalf("got %v (%T), want zero VirtualDentry when holdFS is false", v, v)
				}
			},
		},
		{
			name:      "vfs.CtxMountNamespace",
			key:       vfs.CtxMountNamespace,
			checkZero: wantNil,
			checkPop:  wantNil,
		},
		{
			name:      "vfs.CtxRestoreFilesystemFDMap",
			key:       vfs.CtxRestoreFilesystemFDMap,
			checkZero: wantNil,
			checkPop:  wantNil,
		},
		{
			name: "kernel.CtxKernel",
			key:  kernel.CtxKernel,
			checkZero: func(t *testing.T, v any) {
				if v != k {
					t.Fatalf("got %v, want k %p", v, k)
				}
			},
			checkPop: func(t *testing.T, v any) {
				if v != k {
					t.Fatalf("got %v, want k %p", v, k)
				}
			},
		},
		{
			name:      "kernel.CtxPIDNamespace",
			key:       kernel.CtxPIDNamespace,
			checkZero: wantNil,
			checkPop: func(t *testing.T, v any) {
				if v != pidns {
					t.Fatalf("got %v, want pidns %p", v, pidns)
				}
			},
		},
		{
			name:      "kernel.CtxUTSNamespace",
			key:       kernel.CtxUTSNamespace,
			checkZero: wantNil,
			checkPop:  wantNil,
		},
		{
			name:      "ipc.CtxIPCNamespace",
			key:       ipc.CtxIPCNamespace,
			checkZero: wantNil,
			checkPop:  wantNil,
		},
		{
			name: "inet.CtxNamespace",
			key:  inet.CtxNamespace,
			checkZero: func(t *testing.T, v any) {
				if ns, ok := v.(*inet.Namespace); !ok || ns != nil {
					t.Fatalf("got %T %v, want typed nil namespace", v, v)
				}
			},
			checkPop: func(t *testing.T, v any) {
				if v != netns {
					t.Fatalf("got %v, want captured namespace %p", v, netns)
				}
				netns.DecRef(nsCtx)
			},
		},
		{
			name:      "inet.CtxStack",
			key:       inet.CtxStack,
			checkZero: wantNil,
			checkPop: func(t *testing.T, v any) {
				if v != testStack {
					t.Fatalf("got %v, want testStack %p", v, testStack)
				}
			},
		},
		{
			name:      "inet.CtxNamespaceByFD",
			key:       inet.CtxNamespaceByFD,
			checkZero: wantNil,
			checkPop:  wantNil,
		},
		{
			name: "kernel.CtxCanTrace",
			key:  kernel.CtxCanTrace,
			checkZero: func(t *testing.T, v any) {
				if fn, ok := v.(func(*kernel.Task, bool) bool); !ok || fn(nil, false) {
					t.Fatalf("got %v (%T), want deny-all CanTrace func", v, v)
				}
			},
			checkPop: func(t *testing.T, v any) {
				if fn, ok := v.(func(*kernel.Task, bool) bool); !ok || fn(nil, false) {
					t.Fatalf("got %v (%T), want deny-all CanTrace func", v, v)
				}
			},
		},
		{
			name:      "kernel.CtxThreadIdentity",
			key:       kernel.CtxThreadIdentity,
			checkZero: wantNoThread,
			checkPop: func(t *testing.T, v any) {
				if v != thread {
					t.Fatalf("got %v, want the captured ThreadIdentity", v)
				}
			},
		},
		{
			name:      "kernel.CtxTask",
			key:       kernel.CtxTask,
			checkZero: wantNil,
			checkPop:  wantNil,
		},
		{
			name:      "kernel.CtxCgroupNamespace",
			key:       kernel.CtxCgroupNamespace,
			checkZero: wantNil,
			checkPop: func(t *testing.T, v any) {
				if v != cgroupns {
					t.Fatalf("got %v, want captured cgroupns %p", v, cgroupns)
				}
			},
		},
		{
			name:      "kernel.CtxThreadGroup",
			key:       kernel.CtxThreadGroup,
			checkZero: wantNil,
			checkPop: func(t *testing.T, v any) {
				if v != tg {
					t.Fatalf("got %v, want captured thread group %p", v, tg)
				}
			},
		},
		{
			name:      "kernel.CtxFSRestore",
			key:       kernel.CtxFSRestore,
			checkZero: wantNil,
			checkPop:  wantNil,
		},
		{
			name:      "linux.CtxSignalNoInfoFunc",
			key:       linux.CtxSignalNoInfoFunc,
			checkZero: wantNil,
			checkPop: func(t *testing.T, v any) {
				if _, ok := v.(func(linux.Signal) error); !ok {
					t.Fatalf("got %v (%T), want a signal func for the captured thread group", v, v)
				}
			},
		},
		{
			name:      "ktime.CtxRealtimeClock",
			key:       ktime.CtxRealtimeClock,
			checkZero: wantNil,
			checkPop:  wantNil,
		},
		{
			name:      "unknown",
			key:       struct{ tag string }{"unknown"},
			checkZero: wantNil,
			checkPop:  wantNil,
		},
	}

	t.Run("recapture", func(t *testing.T) {
		netRefs, cgRefs := netns.GetInode().ReadRefs(), cgroupns.GetInode().ReadRefs()
		id, err := captureIdentityWithCreds(populatedW, nil, nil, false, false, false)
		if err != nil {
			t.Fatal(err)
		}
		if id.tg != tg || id.tgid != 1234 || id.netns != netns || id.cgroupns != cgroupns {
			t.Error("worker did not retain the original caller and namespaces")
		}
		if id.thread != thread {
			t.Error("nested request does not name the original thread")
		}
		if netns.GetInode().ReadRefs() != netRefs+1 || cgroupns.GetInode().ReadRefs() != cgRefs+1 {
			t.Error("nested request does not own its namespace references")
		}
		id.release(nsCtx)
		if netns.GetInode().ReadRefs() != netRefs || cgroupns.GetInode().ReadRefs() != cgRefs {
			t.Error("nested request did not release its namespace references")
		}
	})

	t.Run("recapture/SQPOLL", func(t *testing.T) {
		reg := newRegistry()
		sp, err := validateAndInitSQPoll(populatedW, k, reg, &linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL})
		if err != nil {
			t.Fatal(err)
		}
		defer reg.releaseSQPollRing()
		defer sp.releaseCreatorRefs(nsCtx)
		if sp.creatorTG != tg || sp.creatorThread != thread {
			t.Error("nested SQPOLL ring does not name the original thread")
		}
	})

	ns, bound := inet.NamespaceFromContext(populatedW)
	if !bound || ns != netns {
		t.Fatalf("captured namespace: got (%p, %t), want (%p, true)", ns, bound, netns)
	}
	ns.DecRef(nsCtx)
	for _, tc := range cases {
		t.Run(tc.name+"/empty", func(t *testing.T) {
			tc.checkZero(t, emptyW.Value(tc.key))
		})
		t.Run(tc.name+"/populated", func(t *testing.T) {
			tc.checkPop(t, populatedW.Value(tc.key))
		})
	}
}
