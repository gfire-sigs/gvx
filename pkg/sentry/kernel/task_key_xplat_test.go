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

package kernel

import (
	"bytes"
	stdcontext "context"
	"testing"

	"z.gfire.dev/gvx/pkg/abi"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/state"
)

// KEY_USR_SEARCH from Linux's key permission layout.
const sessionKeyringOwnerSearch auth.KeyPermissions = 0x00080000

func newKeyringTestKernel(limit int32) *Kernel {
	ns := auth.NewRootUserNamespace()
	k := &Kernel{rootUserNamespace: ns}
	k.tasks = newTaskSet(NewRootPIDNamespace(ns))
	k.MaxKeySetSize.Store(limit)
	return k
}

// addKeyringTestTask publishes a task without starting it. inherited models
// the keyring passed in TaskConfig when clone publishes its child.
func addKeyringTestTask(k *Kernel, creds *auth.Credentials, inherited *auth.Key) *Task {
	ts := k.TaskSet()
	ts.mu.Lock()
	defer ts.mu.Unlock()
	pidns := ts.Root
	tid := ThreadID(len(pidns.tasks) + 1)
	tg := &ThreadGroup{threadGroupNode: threadGroupNode{pidns: pidns}, signalHandlers: &SignalHandlers{}}
	task := &Task{
		k:              k,
		taskNode:       taskNode{tg: tg},
		sessionKeyring: inherited,
	}
	task.creds.Store(creds)
	tg.leader = task
	pidns.tasks[tid] = task
	pidns.tids[task] = tid
	pidns.tgids[tg] = tid
	task.updateInfoLocked()
	return task
}

func joinTestSessionKeyring(t *testing.T, task *Task, name *string) *auth.Key {
	t.Helper()
	key, err := task.JoinSessionKeyring(name)
	if err != nil {
		t.Fatalf("JoinSessionKeyring(%v): %v", name, err)
	}
	return key
}

func requireKeyringEntry(t *testing.T, ns *auth.UserNamespace, key *auth.Key, present bool) {
	t.Helper()
	got, err := ns.Keys.Lookup(key.ID)
	if (got == key) != present {
		t.Fatalf("key %d present = %t, want %t (lookup: %v, %v)", key.ID, got == key, present, got, err)
	}
}

func TestSessionKeyringReclaimsRepeatedJoins(t *testing.T) {
	k := newKeyringTestKernel(2)
	ns := k.RootUserNamespace()
	task := addKeyringTestTask(k, auth.NewRootCredentials(ns), nil)
	for range 10 {
		stale := joinTestSessionKeyring(t, task, nil)
		joinTestSessionKeyring(t, task, nil)
		current := joinTestSessionKeyring(t, task, nil)
		requireKeyringEntry(t, ns, stale, false)
		requireKeyringEntry(t, ns, current, true)
	}
}

func TestSessionKeyringPreservesInheritedAndCrossNamespaceHolders(t *testing.T) {
	k := newKeyringTestKernel(2)
	ns := k.RootUserNamespace()
	creds := auth.NewRootCredentials(ns)
	parent := addKeyringTestTask(k, creds, nil)
	inherited := joinTestSessionKeyring(t, parent, nil)
	child := addKeyringTestTask(k, creds, inherited)
	joinTestSessionKeyring(t, parent, nil)

	checkHeld := func() {
		t.Helper()
		if _, err := parent.JoinSessionKeyring(nil); !linuxerr.Equals(linuxerr.EDQUOT, err) {
			t.Fatalf("join with two held rings: %v, want EDQUOT", err)
		}
		requireKeyringEntry(t, ns, inherited, true)
		if got, err := child.LookupKey(linux.KEY_SPEC_SESSION_KEYRING); got != inherited || err != nil {
			t.Fatalf("child session keyring = (%v, %v), want inherited %v", got, err, inherited)
		}
	}
	checkHeld()

	childNS, err := creds.NewChildUserNamespace()
	if err != nil {
		t.Fatal(err)
	}
	// As with unshare, changing credentials does not release the old ring.
	child.creds.Store(creds.ForkIntoUserNamespace(childNS))
	checkHeld()
	joinTestSessionKeyring(t, child, nil)
	joinTestSessionKeyring(t, parent, nil)
	requireKeyringEntry(t, ns, inherited, false)
}

func TestSessionKeyringReclaimIgnoresForeignSerialCollision(t *testing.T) {
	k := newKeyringTestKernel(2)
	ns := k.RootUserNamespace()
	creds := auth.NewRootCredentials(ns)
	holder := addKeyringTestTask(k, creds, nil)
	stale := joinTestSessionKeyring(t, holder, nil)
	live := joinTestSessionKeyring(t, holder, nil)

	// Restore the same serials into a separate user namespace's key set.
	// Only the foreign pointer will be held by the other task.
	foreignNS, err := creds.NewChildUserNamespace()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := state.Save(stdcontext.Background(), &buf, &ns.Keys); err != nil {
		t.Fatal(err)
	}
	if _, err := state.Load(stdcontext.Background(), &buf, &foreignNS.Keys); err != nil {
		t.Fatal(err)
	}
	foreign, err := foreignNS.Keys.Lookup(stale.ID)
	if err != nil {
		t.Fatal(err)
	}
	addKeyringTestTask(k, creds.ForkIntoUserNamespace(foreignNS), foreign)

	joinTestSessionKeyring(t, holder, nil)
	requireKeyringEntry(t, ns, stale, false)
	requireKeyringEntry(t, ns, live, true)
	requireKeyringEntry(t, foreignNS, foreign, true)
}

func TestSessionKeyringHonorsLiveQuota(t *testing.T) {
	for _, tc := range []struct {
		name string
		kuid auth.KUID
	}{
		{"root", auth.RootKUID},
		{"nonroot", 1000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := newKeyringTestKernel(1)
			ns := k.RootUserNamespace()
			creds := auth.NewUserCredentials(tc.kuid, auth.RootKGID, nil, nil, ns)
			holder := addKeyringTestTask(k, creds, nil)
			key := joinTestSessionKeyring(t, holder, nil)
			other := addKeyringTestTask(k, creds, nil)
			if _, err := other.JoinSessionKeyring(nil); !linuxerr.Equals(linuxerr.EDQUOT, err) {
				t.Errorf("join at quota: %v, want EDQUOT", err)
			}
			if _, err := other.LookupKey(linux.KEY_SPEC_SESSION_KEYRING); !linuxerr.Equals(linuxerr.EDQUOT, err) {
				t.Errorf("implicit lookup at quota: %v, want EDQUOT", err)
			}
			if err := other.SetPermsOnKey(linux.KEY_SPEC_SESSION_KEYRING, 0); !linuxerr.Equals(linuxerr.EDQUOT, err) {
				t.Errorf("implicit setperm at quota: %v, want EDQUOT", err)
			}
			requireKeyringEntry(t, ns, key, true)
		})
	}
}

func TestSessionKeyringImplicitCreationReclaims(t *testing.T) {
	for _, op := range []string{"lookup", "setperm"} {
		t.Run(op, func(t *testing.T) {
			k := newKeyringTestKernel(2)
			ns := k.RootUserNamespace()
			creds := auth.NewRootCredentials(ns)
			holder := addKeyringTestTask(k, creds, nil)
			stale := joinTestSessionKeyring(t, holder, nil)
			live := joinTestSessionKeyring(t, holder, nil)
			other := addKeyringTestTask(k, creds, nil)
			perms := auth.DefaultUnnamedSessionKeyringPermissions
			if op == "setperm" {
				perms |= sessionKeyringOwnerSearch
				if err := other.SetPermsOnKey(linux.KEY_SPEC_SESSION_KEYRING, perms); err != nil {
					t.Fatalf("implicit setperm: %v", err)
				}
			}
			key, err := other.LookupKey(linux.KEY_SPEC_SESSION_KEYRING)
			if err != nil {
				t.Fatalf("lookup session keyring: %v", err)
			}
			if key.Description != auth.DefaultSessionKeyringName || key.Permissions() != perms {
				t.Fatalf("implicit session keyring %v has wrong description or permissions, want %q and %v", key, auth.DefaultSessionKeyringName, perms)
			}
			requireKeyringEntry(t, ns, stale, false)
			requireKeyringEntry(t, ns, live, true)
			requireKeyringEntry(t, ns, key, true)
		})
	}
}

func TestSessionKeyringConcurrentNamedJoinAndReclaim(t *testing.T) {
	k := newKeyringTestKernel(3)
	ns := k.RootUserNamespace()
	creds := auth.NewRootCredentials(ns)
	holder := addKeyringTestTask(k, creds, nil)
	name := "shared"
	named := joinTestSessionKeyring(t, holder, &name)
	if err := holder.SetPermsOnKey(named.ID, named.Permissions()|sessionKeyringOwnerSearch); err != nil {
		t.Fatal(err)
	}
	stale := joinTestSessionKeyring(t, holder, nil)
	live := joinTestSessionKeyring(t, holder, nil)
	joiner := addKeyringTestTask(k, creds, nil)
	creator := addKeyringTestTask(k, creds, nil)

	start := make(chan struct{})
	done := make(chan struct{})
	var joined *auth.Key
	var joinErr error
	go func() {
		<-start
		joined, joinErr = joiner.JoinSessionKeyring(&name)
		close(done)
	}()
	close(start)
	fresh, createErr := creator.JoinSessionKeyring(nil)
	<-done
	if joinErr != nil || createErr != nil {
		t.Fatalf("concurrent named join: %v; creating join: %v", joinErr, createErr)
	}
	// Either the join pinned the old named ring, or reclamation removed it
	// first and the join created a replacement. A successful join must not
	// leave the task holding a ring that has been removed from the set.
	requireKeyringEntry(t, ns, joined, true)
	requireKeyringEntry(t, ns, fresh, true)
	requireKeyringEntry(t, ns, live, true)
	requireKeyringEntry(t, ns, stale, false)
}

// This platform needs no guest execution; it only provides a context for the
// restored task objects.
type keyringRestorePlatform struct{ platform.Platform }

func (keyringRestorePlatform) NewContext(context.Context) platform.Context { return nil }

func TestSessionKeyringReclaimsAfterCheckpoint(t *testing.T) {
	k := newKeyringTestKernel(2)
	ns := k.RootUserNamespace()
	creds := auth.NewRootCredentials(ns)
	holder := addKeyringTestTask(k, creds, nil)
	stale := joinTestSessionKeyring(t, holder, nil)
	name := "saved"
	live := joinTestSessionKeyring(t, holder, &name)
	if err := holder.SetPermsOnKey(live.ID, live.Permissions()|sessionKeyringOwnerSearch); err != nil {
		t.Fatal(err)
	}
	peer := addKeyringTestTask(k, creds, nil)
	if got := joinTestSessionKeyring(t, peer, &name); got != live {
		t.Fatalf("peer joined %v, want %v", got, live)
	}

	st, ok := LookupSyscallTable(abi.Linux, arch.Host)
	if !ok {
		// TaskImage saves only the table identity, so keep a matching table
		// installed until both task images have been restored.
		st = &SyscallTable{OS: abi.Linux, Arch: arch.Host}
		tables := allSyscallTables
		allSyscallTables = append(tables[:len(tables):len(tables)], st)
		t.Cleanup(func() { allSyscallTables = tables })
	}
	holder.image.st, peer.image.st = st, st
	var buf bytes.Buffer
	if _, err := state.Save(stdcontext.Background(), &buf, k); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := &Kernel{Platform: keyringRestorePlatform{}}
	if _, err := state.Load(stdcontext.Background(), &buf, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}

	pidns := restored.RootPIDNamespace()
	holder, peer = pidns.TaskWithID(1), pidns.TaskWithID(2)
	if holder == nil || peer == nil {
		t.Fatal("checkpoint did not restore both tasks")
	}
	ns = restored.RootUserNamespace()
	live, err := ns.Keys.Lookup(live.ID)
	if err != nil {
		t.Fatalf("lookup restored shared ring: %v", err)
	}
	stale, err = ns.Keys.Lookup(stale.ID)
	if err != nil {
		t.Fatalf("lookup restored unused ring: %v", err)
	}
	for _, task := range []*Task{holder, peer} {
		if got, err := task.LookupKey(linux.KEY_SPEC_SESSION_KEYRING); got != live || err != nil {
			t.Fatalf("restored session keyring = (%v, %v), want %v", got, err, live)
		}
	}
	joinTestSessionKeyring(t, holder, nil)
	requireKeyringEntry(t, ns, stale, false)
	requireKeyringEntry(t, ns, live, true)
}
