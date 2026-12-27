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
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// rootOnlyFile checks on every write that the credentials of the caller may
// write a file of root with mode 0600, as /proc/sys/kernel/dmesg_restrict does.
type rootOnlyFile struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
}

func (*rootOnlyFile) Release(context.Context) {}

func (*rootOnlyFile) PWrite(ctx context.Context, src usermem.IOSequence, _ int64, _ vfs.WriteOptions) (int64, error) {
	creds := auth.CredentialsFromContext(ctx)
	if err := vfs.GenericCheckPermissions(creds, vfs.MayWrite, 0o600, nil, auth.RootKUID, auth.RootKGID); err != nil {
		return 0, err
	}
	return src.NumBytes(), nil
}

func (f *rootOnlyFile) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	return f.PWrite(ctx, src, 0, opts)
}

// openRootOnlyFile returns an open rootOnlyFile that lives until t ends.
func openRootOnlyFile(t *testing.T, k *kernel.Kernel) *vfs.FileDescription {
	t.Helper()
	sctx := k.SupervisorContext()
	vd := k.VFS().NewAnonVirtualDentry("[root-only]")
	defer vd.DecRef(sctx)
	f := &rootOnlyFile{}
	creds := auth.NewRootCredentials(k.RootUserNamespace())
	if err := f.vfsfd.Init(f, linux.O_RDWR, creds, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{UseDentryMetadata: true}); err != nil {
		t.Fatalf("rootOnlyFile.Init: %v", err)
	}
	t.Cleanup(func() { f.vfsfd.DecRef(sctx) })
	return &f.vfsfd
}

// spawnUser starts a peer task of user and group 1000 without capabilities.
func spawnUser(t *testing.T, h *ioUringTaskHarness) *ioUringTaskHarness {
	t.Helper()
	creds := auth.NewUserCredentials(1000, 1000, nil, &auth.TaskCapabilities{}, h.k.RootUserNamespace())
	return spawnPeerTaskWithCreds(t, h, creds)
}

// attachRig attaches the ring in ringFile to task, with the scratch page of h.
// It continues at the ring positions in user memory.
func attachRig(h *ioUringTaskHarness, task *kernel.Task, ringFile *vfs.FileDescription, params linux.IOUringParams) (*ringRig, error) {
	ring, err := attachTaskRing(task, ringFile, params)
	if err != nil {
		return nil, err
	}
	if ring.sqTail, err = getUserU32(task, ring.ringsAddr+hostarch.Addr(params.SqOff.Tail)); err != nil {
		return nil, err
	}
	if ring.cqHead, err = getUserU32(task, ring.ringsAddr+hostarch.Addr(params.CqOff.Head)); err != nil {
		return nil, err
	}
	return &ringRig{taskRingHelper: ring, h: h, arena: newUserArena(task, h.scratch)}, nil
}

// asPersonality sets the personality of sqe.
func asPersonality(sqe rawIOUringSQE, id uint16) rawIOUringSQE {
	sqe.personality = id
	return sqe
}

// TestIOUringPersonalityRegistration verifies the arguments of
// REGISTER_PERSONALITY and UNREGISTER_PERSONALITY, and that an ID is valid only
// on its ring and until it is unregistered.
func TestIOUringPersonalityRegistration(t *testing.T) {
	runRingTest(t, "iouring-personality-register", 0, func(r *ringRig) error {
		id, err := registerIOUringOpN(r.task, r.ringFD, linux.IORING_REGISTER_PERSONALITY, 0, 0)
		if err != nil || id < 1 {
			return fmt.Errorf("REGISTER_PERSONALITY = (%d, %w), want a positive ID", id, err)
		}
		other, err := newTaskRingHelper(r.task, r.h.scratch+hostarch.Addr(hostarch.PageSize), 8, 0)
		if err != nil {
			return err
		}
		nop := rawIOUringSQE{opcode: linux.IORING_OP_NOP}
		valid := asPersonality(nop, uint16(id))
		einval := errRes(linuxerr.EINVAL)
		if err := r.expect("registered ID", valid, 0); err != nil {
			return err
		}
		if err := r.expect("unknown ID", asPersonality(nop, 9999), einval); err != nil {
			return err
		}
		if err := other.expect("ID of another ring", valid, einval); err != nil {
			return err
		}
		if err := r.expectRegisters([]registerStep{
			{"register with an argument", linux.IORING_REGISTER_PERSONALITY, r.h.scratch, 0, linuxerr.EINVAL},
			{"register with a count", linux.IORING_REGISTER_PERSONALITY, 0, 1, linuxerr.EINVAL},
			{"unregister ID 0", linux.IORING_UNREGISTER_PERSONALITY, 0, 0, linuxerr.EINVAL},
			{"unregister", linux.IORING_UNREGISTER_PERSONALITY, 0, uint32(id), nil},
			{"unregister twice", linux.IORING_UNREGISTER_PERSONALITY, 0, uint32(id), linuxerr.EINVAL},
		}); err != nil {
			return err
		}
		return r.expect("unregistered ID", valid, einval)
	})
}

// TestIOUringPersonalityCredentials verifies that a request runs with the
// credentials of its personality on the submitter, on a worker, and in task
// work, and with those of the submitter without one.
func TestIOUringPersonalityCredentials(t *testing.T) {
	root := bootIOUringTestTask(t, "iouring-personality")
	gate := openRootOnlyFile(t, root.k)
	user := spawnUser(t, root)
	var r *ringRig
	root.run(t, func(task *kernel.Task) (err error) {
		r, err = newRingRig(root, task, 0)
		return err
	})
	ringFile := shareRing(t, root, r.taskRingHelper)
	defer ringFile.DecRef(root.k.SupervisorContext())
	rootID := registerPersonality(t, root, ringFile)
	userID := registerPersonality(t, user, ringFile)
	if rootID == userID {
		t.Fatalf("both personalities have ID %d", rootID)
	}

	eacces := errRes(linuxerr.EACCES)
	user.run(t, func(task *kernel.Task) error {
		r, write, err := gateRig(user, task, ringFile, gate, r.params)
		if err != nil {
			return err
		}
		pipes := r.arena.reserve(8)
		if err := r.expectSteps([]ringStep{
			{"user", write, eacces},
			{"root personality", asPersonality(write, rootID), 2},
			{"root personality on a worker", asPersonality(withAsync(write), rootID), 2},
			{"PIPE with the root personality", asPersonality(pipeSQE(pipes, 0, 0), rootID), 0},
		}); err != nil {
			return err
		}
		return expectPipeOwner(task, pipes, 0)
	})
	root.run(t, func(task *kernel.Task) error {
		r, write, err := gateRig(root, task, ringFile, gate, r.params)
		if err != nil {
			return err
		}
		return r.expectSteps([]ringStep{
			{"root", write, 2},
			{"user personality", asPersonality(write, userID), eacces},
		})
	})
}

// gateRig attaches the ring to task and returns a WRITE of 2 bytes to gate.
func gateRig(h *ioUringTaskHarness, task *kernel.Task, ringFile, gate *vfs.FileDescription, params linux.IOUringParams) (*ringRig, rawIOUringSQE, error) {
	r, err := attachRig(h, task, ringFile, params)
	if err != nil {
		return nil, rawIOUringSQE{}, err
	}
	fd, err := task.NewFDFrom(0, gate, kernel.FDFlags{})
	write := rawIOUringSQE{opcode: linux.IORING_OP_WRITE, fd: fd, addr: r.arena.put([]byte("1\n")), length: 2}
	return r, write, err
}

// expectPipeOwner checks the owner of the pipe whose descriptors PIPE stored
// at addr.
func expectPipeOwner(task *kernel.Task, addr uint64, id auth.KUID) error {
	fds, err := getInt32Slice(task, hostarch.Addr(addr), 2)
	if err != nil {
		return err
	}
	return expectOwner(task, "PIPE", fds[0], id)
}

// TestIOUringSQPollPersonality verifies personalities on an SQPOLL ring: on a
// worker, after a link, and in a PIPE that runs in the task work of the owner.
func TestIOUringSQPollPersonality(t *testing.T) {
	root := bootIOUringTestTask(t, "sqpoll-personality")
	gate := openRootOnlyFile(t, root.k)
	user := spawnUser(t, root)
	var ring *taskRingHelper
	root.run(t, func(task *kernel.Task) (err error) {
		ring, err = newTaskSQPollRing(task, root.scratch, 16, 100)
		return err
	})
	ringFile := shareRing(t, root, ring)
	defer ringFile.DecRef(root.k.SupervisorContext())
	rootID := registerPersonality(t, root, ringFile)
	userID := registerPersonality(t, user, ringFile)

	root.run(t, func(task *kernel.Task) error {
		r, write, err := gateRig(root, task, ringFile, gate, ring.params)
		if err != nil {
			return err
		}
		pipes := r.arena.reserve(8)
		nop := rawIOUringSQE{opcode: linux.IORING_OP_NOP}
		head := withUserData(nop, 2)
		head.flags = linux.IOSQE_IO_LINK
		got, err := r.sqpollBatch([]rawIOUringSQE{
			withUserData(asPersonality(withAsync(write), userID), 1),
			head,
			withUserData(asPersonality(write, userID), 3),
			withUserData(asPersonality(write, rootID), 4),
			withUserData(asPersonality(pipeSQE(pipes, 0, 0), userID), 5),
			withUserData(asPersonality(nop, 9999), 6),
		})
		if err != nil {
			return err
		}
		eacces := errRes(linuxerr.EACCES)
		want := map[uint64]int32{1: eacces, 2: 0, 3: eacces, 4: 2, 5: 0, 6: errRes(linuxerr.EINVAL)}
		for userData, res := range want {
			if got[userData] != res {
				return fmt.Errorf("SQPOLL results = %v, want %v", got, want)
			}
		}
		return expectPipeOwner(task, pipes, 1000)
	})
}
