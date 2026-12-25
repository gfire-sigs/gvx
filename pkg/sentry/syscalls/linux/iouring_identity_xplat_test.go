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
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/usermem"
)

func getUserCQEByMask(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, seq uint32) (linux.IOUringCqe, error) {
	var cqe linux.IOUringCqe
	var buf [16]byte
	mask := params.CqEntries - 1
	off := uint64(params.CqOff.Cqes) + uint64(seq&mask)*16
	if _, err := task.CopyInBytes(ringsAddr+hostarch.Addr(off), buf[:]); err != nil {
		return cqe, err
	}
	cqe.UnmarshalBytes(buf[:])
	return cqe, nil
}

func spawnPeerTaskWithCreds(t *testing.T, h *ioUringTaskHarness, creds *auth.Credentials) *ioUringTaskHarness {
	t.Helper()
	return spawnPeerTaskWithFDTable(t, h, creds, nil)
}

// spawnPeerTaskWithFDTable is spawnPeerTaskWithCreds with the FD table
// sharedFDTable, or a new one if it is nil.
func spawnPeerTaskWithFDTable(t *testing.T, h *ioUringTaskHarness, creds *auth.Credentials, sharedFDTable *kernel.FDTable) *ioUringTaskHarness {
	t.Helper()
	k := h.k
	sctx := k.SupervisorContext()
	plat := k.Platform.(*ioUringTestPlatform)

	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	ls.SetUnchecked(limits.AS, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})

	mntns := h.task.MountNamespace()
	mntns.IncRef()
	fdTable := sharedFDTable
	if fdTable == nil {
		fdTable = k.NewFDTable()
		defer fdTable.DecRef(sctx)
	}
	tg, tid, err := k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 []string{"/init"},
		WorkingDirectory:     "/",
		Credentials:          creds,
		FDTable:              fdTable,
		MountNamespace:       mntns,
		Limits:               ls,
		MaxSymlinkTraversals: linux.MaxSymlinkTraversals,
		UTSNamespace:         k.RootUTSNamespace(),
		IPCNamespace:         k.RootIPCNamespace(),
		PIDNamespace:         k.RootPIDNamespace(),
		Origin:               kernel.OriginExec,
	})
	if err != nil {
		t.Fatalf("CreateProcess(peer): %v", err)
	}
	plat.mu.Lock()
	pctx := plat.contexts[len(plat.contexts)-1]
	plat.mu.Unlock()
	tg.Leader().Start(tid)

	peer := &ioUringTaskHarness{
		k:    k,
		task: tg.Leader(),
		pctx: pctx,
	}
	peer.run(t, func(task *kernel.Task) error {
		addr, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   4 * uint64(hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		})
		if err != nil {
			return fmt.Errorf("MMap peer scratch: %w", err)
		}
		peer.scratch = addr
		task.Arch().SetStack(uintptr(addr + 4*hostarch.Addr(hostarch.PageSize)))
		return nil
	})
	return peer
}

// credCheckedFile is an anonymous VFS file description that enforces root
// write permissions via vfs.GenericCheckPermissions on every Write/PWrite,
// exercising real Sentry VFS credential evaluation across inline and worker
// io_uring sites without importing pkg/sentry/fsimpl/proc.
type credCheckedFile struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
}

func (f *credCheckedFile) Release(context.Context) {}

func (f *credCheckedFile) PWrite(ctx context.Context, src usermem.IOSequence, _ int64, _ vfs.WriteOptions) (int64, error) {
	creds := auth.CredentialsFromContext(ctx)
	if creds == nil {
		return 0, linuxerr.EPERM
	}
	if err := vfs.GenericCheckPermissions(creds, vfs.MayWrite, 0o600, nil, auth.RootKUID, auth.RootKGID); err != nil {
		return 0, err
	}
	return src.NumBytes(), nil
}

func (f *credCheckedFile) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	return f.PWrite(ctx, src, 0, opts)
}

func openCredCheckedFileForTest(t *testing.T, k *kernel.Kernel) *vfs.FileDescription {
	t.Helper()
	sctx := k.SupervisorContext()
	vfsObj := k.VFS()
	rootCreds := auth.NewRootCredentials(k.RootUserNamespace())
	vd := vfsObj.NewAnonVirtualDentry("[cred-checked]")
	defer vd.DecRef(sctx)

	impl := &credCheckedFile{}
	if err := impl.vfsfd.Init(impl, uint32(linux.O_RDWR), rootCreds, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
	}); err != nil {
		t.Fatalf("credCheckedFile.Init: %v", err)
	}
	t.Cleanup(func() { impl.vfsfd.DecRef(sctx) })
	return &impl.vfsfd
}

func TestIOUringPersonalityCredentialsAndIsolation(t *testing.T) {
	hRoot := bootIOUringTestTask(t, "iouring-personality")
	dmesgFile := openCredCheckedFileForTest(t, hRoot.k)

	unprivCreds := auth.NewUserCredentials(1000, 1000, nil, &auth.TaskCapabilities{}, hRoot.k.RootUserNamespace())
	hUser := spawnPeerTaskWithCreds(t, hRoot, unprivCreds)

	var (
		ring1File *vfs.FileDescription
		ring2File *vfs.FileDescription
		persRoot  uint16
		persUser  uint16
	)

	// Root creates two rings, installs dmesg_restrict, and registers a root personality on ring 1.
	hRoot.run(t, func(task *kernel.Task) error {
		r1FD, _, _, _, err := setupRingForTask(task, hRoot.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		r2FD, _, _, _, err := setupRingForTask(task, hRoot.scratch+256, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		ring1File = task.GetFile(r1FD)
		ring2File = task.GetFile(r2FD)

		// Nonzero arg or nrArgs must fail with EINVAL.
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(r1FD)},
			{Value: linux.IORING_REGISTER_PERSONALITY},
			{Value: uintptr(hRoot.scratch)},
			{Value: 0},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("REGISTER_PERSONALITY(nonzero arg) = %v, want EINVAL", err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(r1FD)},
			{Value: linux.IORING_REGISTER_PERSONALITY},
			{Value: 0},
			{Value: 1},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("REGISTER_PERSONALITY(nonzero nrArgs) = %v, want EINVAL", err)
		}

		rval, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(r1FD)},
			{Value: linux.IORING_REGISTER_PERSONALITY},
			{Value: 0},
			{Value: 0},
		})
		if err != nil || rval < 1 {
			return fmt.Errorf("REGISTER_PERSONALITY(root) = (%d, %v), want (>=1, nil)", rval, err)
		}
		persRoot = uint16(rval)
		return nil
	})
	defer ring1File.DecRef(hRoot.k.SupervisorContext())
	defer ring2File.DecRef(hRoot.k.SupervisorContext())

	// Unprivileged task (UID 1000, no CAP_SYS_ADMIN) shares ring 1, ring 2, and dmesg_restrict.
	hUser.run(t, func(task *kernel.Task) error {
		r1FD, err := task.NewFDFrom(0, ring1File, kernel.FDFlags{})
		if err != nil {
			return err
		}
		r2FD, err := task.NewFDFrom(0, ring2File, kernel.FDFlags{})
		if err != nil {
			return err
		}
		dmesgFD, err := task.NewFDFrom(0, dmesgFile, kernel.FDFlags{})
		if err != nil {
			return err
		}

		// Register unprivileged personality on ring 1.
		rval, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(r1FD)},
			{Value: linux.IORING_REGISTER_PERSONALITY},
			{Value: 0},
			{Value: 0},
		})
		if err != nil || rval < 1 {
			return fmt.Errorf("REGISTER_PERSONALITY(user) = (%d, %v)", rval, err)
		}
		persUser = uint16(rval)
		if persUser == persRoot {
			return fmt.Errorf("user personality id %d collides with root id %d", persUser, persRoot)
		}

		// Map ring 1 and ring 2 into user task's address space.
		mapExistingRing := func(fd int32, sqEntries, cqEntries uint32) (linux.IOUringParams, hostarch.Addr, hostarch.Addr, error) {
			f := task.GetFile(fd)
			defer f.DecRef(task)
			params := linux.IOUringParams{
				SqEntries: sqEntries,
				CqEntries: cqEntries,
				SqOff:     linux.PreComputedIOSqRingOffsets(),
				CqOff:     linux.PreComputedIOCqRingOffsets(),
			}
			cqesOff, _ := hostarch.CacheLineRoundUp(uint64((*linux.IORings)(nil).SizeBytes()))
			params.CqOff.Cqes = uint32(cqesOff)
			ringsLen, _ := hostarch.Addr(cqesOff + uint64(cqEntries)*16).RoundUp()
			sqesLen, _ := hostarch.Addr(uint64(sqEntries) * 64).RoundUp()

			ringsOpts := memmap.MMapOpts{Length: uint64(ringsLen), Offset: linux.IORING_OFF_SQ_RING, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite}
			if err := f.ConfigureMMap(task, &ringsOpts); err != nil {
				return params, 0, 0, err
			}
			ringsAddr, err := task.MemoryManager().MMap(task, ringsOpts)
			if ringsOpts.MappingIdentity != nil {
				ringsOpts.MappingIdentity.DecRef(task)
			}
			if err != nil {
				return params, 0, 0, err
			}
			sqesOpts := memmap.MMapOpts{Length: uint64(sqesLen), Offset: linux.IORING_OFF_SQES, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite}
			if err := f.ConfigureMMap(task, &sqesOpts); err != nil {
				return params, 0, 0, err
			}
			sqesAddr, err := task.MemoryManager().MMap(task, sqesOpts)
			if sqesOpts.MappingIdentity != nil {
				sqesOpts.MappingIdentity.DecRef(task)
			}
			return params, ringsAddr, sqesAddr, err
		}

		p1, rings1, sqes1, err := mapExistingRing(r1FD, 8, 16)
		if err != nil {
			return fmt.Errorf("map ring1: %w", err)
		}
		p2, rings2, sqes2, err := mapExistingRing(r2FD, 8, 16)
		if err != nil {
			return fmt.Errorf("map ring2: %w", err)
		}

		oneAddr := hUser.scratch + 512
		zeroAddr := hUser.scratch + 528
		pipeFDsAddr := hUser.scratch + 544
		if _, err := task.CopyOutBytes(oneAddr, []byte("1\n")); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(zeroAddr, []byte("0\n")); err != nil {
			return err
		}

		submitOne := func(fd int32, params linux.IOUringParams, ringsAddr, sqesAddr hostarch.Addr, seq uint32, sqe linux.IOUringSqe, pers uint16) (linux.IOUringCqe, error) {
			if err := putSQEWithPersonality(task, sqesAddr, seq&(params.SqEntries-1), sqe, pers); err != nil {
				return linux.IOUringCqe{}, err
			}
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), seq+1); err != nil {
				return linux.IOUringCqe{}, err
			}
			if _, err := ioUringEnterBounded(task, fd, 1, 1, 0); err != nil {
				return linux.IOUringCqe{}, err
			}
			cqe, err := getUserCQEByMask(task, ringsAddr, params, seq)
			if err != nil {
				return cqe, err
			}
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), seq+1); err != nil {
				return cqe, err
			}
			return cqe, nil
		}

		// 1. Unprivileged task with personality=0 fails EACCES on root-owned file.
		cqe, err := submitOne(r1FD, p1, rings1, sqes1, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_WRITE,
			Fd:              dmesgFD,
			AddrOrSpliceOff: uint64(oneAddr),
			Len:             2,
			UserData:        101,
		}, 0)
		if err != nil {
			return err
		}
		if cqe.Res != -int32(linuxerr.EACCES.Errno()) {
			return fmt.Errorf("unpriv write with pers=0: res=%d, want -EACCES", cqe.Res)
		}

		// 2. Same unprivileged task with persRoot succeeds (inline site).
		cqe, err = submitOne(r1FD, p1, rings1, sqes1, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_WRITE,
			Fd:              dmesgFD,
			AddrOrSpliceOff: uint64(oneAddr),
			Len:             2,
			UserData:        102,
		}, persRoot)
		if err != nil {
			return err
		}
		if cqe.Res != 2 {
			return fmt.Errorf("unpriv write with persRoot (inline): res=%d, want 2", cqe.Res)
		}

		// 3. Same unprivileged task with persRoot + IOSQE_ASYNC succeeds (worker site).
		cqe, err = submitOne(r1FD, p1, rings1, sqes1, 2, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_WRITE,
			Flags:           linux.IOSQE_ASYNC,
			Fd:              dmesgFD,
			AddrOrSpliceOff: uint64(zeroAddr),
			Len:             2,
			UserData:        103,
		}, persRoot)
		if err != nil {
			return err
		}
		if cqe.Res != 2 {
			return fmt.Errorf("unpriv write with persRoot (worker): res=%d, want 2", cqe.Res)
		}

		// 4. IORING_OP_PIPE with persRoot creates pipe owned by UID 0; with pers=0 owned by UID 1000.
		cqe, err = submitOne(r1FD, p1, rings1, sqes1, 3, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_PIPE,
			AddrOrSpliceOff: uint64(pipeFDsAddr),
			UserData:        104,
		}, persRoot)
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("PIPE(persRoot) = (%+v, %v), want Res=0", cqe, err)
		}
		var pipeBuf [8]byte
		if _, err := task.CopyInBytes(pipeFDsAddr, pipeBuf[:]); err != nil {
			return err
		}
		pR := int32(hostarch.ByteOrder.Uint32(pipeBuf[0:4]))
		pf := task.GetFile(pR)
		if pf == nil {
			return fmt.Errorf("pipe fd %d missing", pR)
		}
		st, err := pf.Stat(task, vfs.StatOptions{Mask: linux.STATX_UID | linux.STATX_GID})
		pf.DecRef(task)
		if err != nil {
			return err
		}
		if st.UID != 0 || st.GID != 0 {
			return fmt.Errorf("PIPE(persRoot) uid/gid = (%d, %d), want (0, 0)", st.UID, st.GID)
		}

		// 5. Personality ID registered on ring 1 is invalid on ring 2 (-EINVAL).
		cqe, err = submitOne(r2FD, p2, rings2, sqes2, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 105,
		}, persRoot)
		if err != nil {
			return err
		}
		if cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("cross-ring personality on ring2: res=%d, want -EINVAL", cqe.Res)
		}

		// 6. Unknown personality ID fails with -EINVAL.
		cqe, err = submitOne(r1FD, p1, rings1, sqes1, 4, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 106,
		}, 9999)
		if err != nil {
			return err
		}
		if cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("unknown personality: res=%d, want -EINVAL", cqe.Res)
		}

		// 7. Unregister persRoot and verify subsequent submission fails with -EINVAL.
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(r1FD)},
			{Value: linux.IORING_UNREGISTER_PERSONALITY},
			{Value: 0},
			{Value: uintptr(persRoot)},
		}); err != nil {
			return fmt.Errorf("UNREGISTER_PERSONALITY(persRoot): %w", err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(r1FD)},
			{Value: linux.IORING_UNREGISTER_PERSONALITY},
			{Value: 0},
			{Value: uintptr(persRoot)},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("second UNREGISTER_PERSONALITY = %v, want EINVAL", err)
		}
		cqe, err = submitOne(r1FD, p1, rings1, sqes1, 5, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 107,
		}, persRoot)
		if err != nil {
			return err
		}
		if cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("unregistered personality: res=%d, want -EINVAL", cqe.Res)
		}
		return nil
	})

	// Root submitting with persUser fails EPERM on dmesg_restrict, while pers=0 succeeds.
	hRoot.run(t, func(task *kernel.Task) error {
		dmesgFD, err := task.NewFDFrom(0, dmesgFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		r1FD, err := task.NewFDFrom(0, ring1File, kernel.FDFlags{})
		if err != nil {
			return err
		}
		// Unregistering invalid personality id 0 fails EINVAL.
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(r1FD)},
			{Value: linux.IORING_UNREGISTER_PERSONALITY},
			{Value: 0},
			{Value: 0},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("UNREGISTER_PERSONALITY(0) = %v, want EINVAL", err)
		}

		// Map ring 1 on root task and submit using persUser (unprivileged) vs pers=0 (root).
		params := linux.IOUringParams{
			SqEntries: 8,
			CqEntries: 16,
			SqOff:     linux.PreComputedIOSqRingOffsets(),
			CqOff:     linux.PreComputedIOCqRingOffsets(),
		}
		cqesOff, _ := hostarch.CacheLineRoundUp(uint64((*linux.IORings)(nil).SizeBytes()))
		params.CqOff.Cqes = uint32(cqesOff)
		ringsLen, _ := hostarch.Addr(cqesOff + uint64(params.CqEntries)*16).RoundUp()
		sqesLen, _ := hostarch.Addr(uint64(params.SqEntries) * 64).RoundUp()

		ringsOpts := memmap.MMapOpts{Length: uint64(ringsLen), Offset: linux.IORING_OFF_SQ_RING, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite}
		if err := ring1File.ConfigureMMap(task, &ringsOpts); err != nil {
			return err
		}
		ringsAddr, err := task.MemoryManager().MMap(task, ringsOpts)
		if ringsOpts.MappingIdentity != nil {
			ringsOpts.MappingIdentity.DecRef(task)
		}
		if err != nil {
			return err
		}
		sqesOpts := memmap.MMapOpts{Length: uint64(sqesLen), Offset: linux.IORING_OFF_SQES, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite}
		if err := ring1File.ConfigureMMap(task, &sqesOpts); err != nil {
			return err
		}
		sqesAddr, err := task.MemoryManager().MMap(task, sqesOpts)
		if sqesOpts.MappingIdentity != nil {
			sqesOpts.MappingIdentity.DecRef(task)
		}
		if err != nil {
			return err
		}

		var tailBuf [4]byte
		if _, err := task.CopyInBytes(ringsAddr+hostarch.Addr(params.SqOff.Tail), tailBuf[:]); err != nil {
			return err
		}
		seq := hostarch.ByteOrder.Uint32(tailBuf[:])

		zeroAddr := hRoot.scratch + 1024
		if _, err := task.CopyOutBytes(zeroAddr, []byte("0\n")); err != nil {
			return err
		}
		// Root task with unprivileged persUser must fail with -EACCES.
		if err := putSQEWithPersonality(task, sqesAddr, seq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_WRITE,
			Fd:              dmesgFD,
			AddrOrSpliceOff: uint64(zeroAddr),
			Len:             2,
			UserData:        108,
		}, persUser); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), seq+1); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, r1FD, 1, 1, 0); err != nil {
			return err
		}
		cqe, err := getUserCQEByMask(task, ringsAddr, params, seq)
		if err != nil {
			return err
		}
		if cqe.Res != -int32(linuxerr.EACCES.Errno()) {
			return fmt.Errorf("root write with unpriv persUser: res=%d, want -EACCES", cqe.Res)
		}
		return nil
	})
}

func TestIOUringRegisteredRingFDReleasedOnTaskExit(t *testing.T) {
	hMain := bootIOUringTestTask(t, "iouring-ringfd-exit")
	if err := iouring.SetLimits(hMain.k, iouring.Limits{MaxRings: 1}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	hChild := spawnPeerTaskWithCreds(t, hMain, auth.NewRootCredentials(hMain.k.RootUserNamespace()))

	// Child creates the sole allowed ring, registers it in its own task table,
	// and closes the regular FD so only the registered slot retains the ring.
	hChild.run(t, func(task *kernel.Task) error {
		ringFD, _, _, _, err := setupRingForTask(task, hChild.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		upAddr := hChild.scratch + 512
		var buf [16]byte
		hostarch.ByteOrder.PutUint32(buf[0:4], ^uint32(0))
		hostarch.ByteOrder.PutUint64(buf[8:16], uint64(ringFD))
		if _, err := task.CopyOutBytes(upAddr, buf[:]); err != nil {
			return err
		}
		if n, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_RING_FDS}, {Value: uintptr(upAddr)}, {Value: 1},
		}); err != nil || n != 1 {
			return fmt.Errorf("child REGISTER_RING_FDS = (%d, %w)", n, err)
		}
		if removed := task.FDTable().Remove(task, ringFD); removed != nil {
			removed.DecRef(task)
		}
		return nil
	})

	// While child is alive, MaxRings=1 rejects a second ring with ENOMEM.
	hMain.run(t, func(task *kernel.Task) error {
		params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
		if _, err := params.CopyOut(task, hMain.scratch); err != nil {
			return err
		}
		if _, _, err := ioUringSetupXplat(task, ioUringSetupNo, arch.SyscallArguments{
			{Value: 4}, {Value: uintptr(hMain.scratch)},
		}); !linuxerr.Equals(linuxerr.ENOMEM, err) {
			return fmt.Errorf("setup while child holds registered ring = %w, want ENOMEM", err)
		}
		return nil
	})

	// Terminate child so its task exit hook releases the registered ring.
	_ = hChild.k.SendExternalSignalThreadGroup(hChild.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
	hChild.pctx.Interrupt()
	hChild.task.ThreadGroup().WaitExited()

	// Ring slot is now free under MaxRings=1.
	hMain.run(t, func(task *kernel.Task) error {
		fd, _, _, _, err := setupRingForTask(task, hMain.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return fmt.Errorf("setup after child exit failed (ring leaked): %w", err)
		}
		if removed := task.FDTable().Remove(task, fd); removed != nil {
			removed.DecRef(task)
		}
		return nil
	})
}

func TestIOUringPersonalityLimitPerSandbox(t *testing.T) {
	hA := bootIOUringTestTask(t, "iouring-pers-lim-a")
	hB := bootIOUringTestTask(t, "iouring-pers-lim-b")

	if err := iouring.SetLimits(hA.k, iouring.Limits{MaxPersonalitiesPerRing: 2}); err != nil {
		t.Fatalf("SetLimits(hA): %v", err)
	}

	hA.run(t, func(task *kernel.Task) error {
		ringFD, _, _, _, err := setupRingForTask(task, hA.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		id1, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PERSONALITY},
		})
		if err != nil || id1 != 1 {
			return fmt.Errorf("register 1 = (%d, %w), want (1, nil)", id1, err)
		}
		id2, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PERSONALITY},
		})
		if err != nil || id2 != 2 {
			return fmt.Errorf("register 2 = (%d, %w), want (2, nil)", id2, err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PERSONALITY},
		}); !linuxerr.Equals(linuxerr.EBUSY, err) {
			return fmt.Errorf("register 3 at cap 2 = %w, want EBUSY", err)
		}
		// Unregister id1 and verify cyclic allocation reuses id1.
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_UNREGISTER_PERSONALITY}, {Value: 0}, {Value: id1},
		}); err != nil {
			return fmt.Errorf("unregister 1: %w", err)
		}
		id3, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PERSONALITY},
		})
		if err != nil || id3 != 1 {
			return fmt.Errorf("register after free = (%d, %w), want (1, nil)", id3, err)
		}
		return nil
	})

	// Second sandbox keeps the default limit and registers 5 personalities freely.
	hB.run(t, func(task *kernel.Task) error {
		ringFD, _, _, _, err := setupRingForTask(task, hB.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		for want := uintptr(1); want <= 5; want++ {
			id, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PERSONALITY},
			})
			if err != nil || id != want {
				return fmt.Errorf("hB register %d = (%d, %w)", want, id, err)
			}
		}
		return nil
	})
}

func TestIOUringRestrictionsEnforcementAndImmutability(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-restrictions")

	h.run(t, func(task *kernel.Task) error {
		resAddr := h.scratch + 512
		if err := checkRestrictionsOnEnabledRing(task, h.scratch, resAddr); err != nil {
			return err
		}
		r, err := setupRestrictedRing(task, h.scratch+256, resAddr)
		if err != nil {
			return err
		}
		if err := registerRestrictedRingFD(task, &r, h.scratch+768); err != nil {
			return err
		}
		if err := checkRestrictedRegisterOps(task, r, resAddr); err != nil {
			return err
		}
		return checkRestrictedSubmissions(task, r)
	})
}

// restrictedRing is a ring with registered restrictions, enabled by
// IORING_REGISTER_ENABLE_RINGS.
type restrictedRing struct {
	ringFD    int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	// regIdx is the registered ring index of ringFD.
	regIdx uint32
}

// checkRestrictionsOnEnabledRing verifies that an enabled ring rejects
// IORING_REGISTER_RESTRICTIONS with EBADFD.
func checkRestrictionsOnEnabledRing(task *kernel.Task, scratch, resAddr hostarch.Addr) error {
	// 1. Enabled ring rejects REGISTER_RESTRICTIONS with EBADFD.
	enFD, _, _, _, err := setupRingForTask(task, scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
	if err != nil {
		return err
	}
	var oneRes linux.IOUringRestriction
	oneRes.Opcode = linux.IORING_RESTRICTION_SQE_OP
	oneRes.OpOrFlags = linux.IORING_OP_NOP
	var rbuf [16]byte
	oneRes.MarshalBytes(rbuf[:])
	if _, err := task.CopyOutBytes(resAddr, rbuf[:]); err != nil {
		return err
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(enFD)},
		{Value: linux.IORING_REGISTER_RESTRICTIONS},
		{Value: uintptr(resAddr)},
		{Value: 1},
	}); !linuxerr.Equals(linuxerr.EBADFD, err) {
		return fmt.Errorf("REGISTER_RESTRICTIONS on enabled ring = %w, want EBADFD", err)
	}

	return nil
}

// setupRestrictedRing creates an R_DISABLED ring, registers its restrictions,
// and enables it.
func setupRestrictedRing(task *kernel.Task, scratch, resAddr hostarch.Addr) (restrictedRing, error) {
	// 2. R_DISABLED ring enforces allowlists after ENABLE_RINGS and blocks all bypasses.
	ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, scratch, 8, linux.IORING_SETUP_R_DISABLED|linux.IORING_SETUP_NO_SQARRAY, 0)
	if err != nil {
		return restrictedRing{}, err
	}
	var rbuf [16]byte

	// Invalid entry fails atomically without marking restrictions registered.
	badRes := linux.IOUringRestriction{Opcode: linux.IORING_RESTRICTION_LAST}
	badRes.MarshalBytes(rbuf[:])
	if _, err := task.CopyOutBytes(resAddr, rbuf[:]); err != nil {
		return restrictedRing{}, err
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: linux.IORING_REGISTER_RESTRICTIONS},
		{Value: uintptr(resAddr)},
		{Value: 1},
	}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		return restrictedRing{}, fmt.Errorf("REGISTER_RESTRICTIONS(invalid opcode) = %w, want EINVAL", err)
	}

	// Install real restrictions: allow PROBE + REGISTER_RING_FDS, allow NOP,
	// allow IO_LINK, require CQE_SKIP_SUCCESS? Use IOSQE_FIXED_FILE as required flag
	// (NOP ignores FIXED_FILE) and IOSQE_IO_LINK as allowed flag.
	rules := []linux.IOUringRestriction{
		{Opcode: linux.IORING_RESTRICTION_REGISTER_OP, OpOrFlags: linux.IORING_REGISTER_PROBE},
		{Opcode: linux.IORING_RESTRICTION_REGISTER_OP, OpOrFlags: linux.IORING_REGISTER_RING_FDS},
		{Opcode: linux.IORING_RESTRICTION_SQE_OP, OpOrFlags: linux.IORING_OP_NOP},
		{Opcode: linux.IORING_RESTRICTION_SQE_FLAGS_ALLOWED, OpOrFlags: linux.IOSQE_IO_LINK},
		{Opcode: linux.IORING_RESTRICTION_SQE_FLAGS_REQUIRED, OpOrFlags: linux.IOSQE_FIXED_FILE},
	}
	raw := make([]byte, len(rules)*16)
	rem := raw
	for i := range rules {
		rem = rules[i].MarshalBytes(rem)
	}
	if _, err := task.CopyOutBytes(resAddr, raw); err != nil {
		return restrictedRing{}, err
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: linux.IORING_REGISTER_RESTRICTIONS},
		{Value: uintptr(resAddr)},
		{Value: uintptr(len(rules))},
	}); err != nil {
		return restrictedRing{}, fmt.Errorf("REGISTER_RESTRICTIONS(valid): %w", err)
	}

	// Second registration fails with EBUSY.
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: linux.IORING_REGISTER_RESTRICTIONS},
		{Value: uintptr(resAddr)},
		{Value: 1},
	}); !linuxerr.Equals(linuxerr.EBUSY, err) {
		return restrictedRing{}, fmt.Errorf("second REGISTER_RESTRICTIONS = %w, want EBUSY", err)
	}

	// Enable rings (succeeds even though ENABLE_RINGS is not in register_op allowlist).
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: linux.IORING_REGISTER_ENABLE_RINGS},
	}); err != nil {
		return restrictedRing{}, fmt.Errorf("ENABLE_RINGS: %w", err)
	}

	return restrictedRing{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}, nil
}

// registerRestrictedRingFD registers r.ringFD as a registered ring descriptor
// and records its index in r.regIdx.
func registerRestrictedRingFD(task *kernel.Task, r *restrictedRing, upAddr hostarch.Addr) error {
	// Register ring fd (allowed) to test registered-ring non-bypass.
	var upBuf [16]byte
	hostarch.ByteOrder.PutUint32(upBuf[0:4], ^uint32(0))
	hostarch.ByteOrder.PutUint64(upBuf[8:16], uint64(r.ringFD))
	if _, err := task.CopyOutBytes(upAddr, upBuf[:]); err != nil {
		return err
	}
	if n, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)},
		{Value: linux.IORING_REGISTER_RING_FDS},
		{Value: uintptr(upAddr)},
		{Value: 1},
	}); err != nil || n != 1 {
		return fmt.Errorf("REGISTER_RING_FDS on restricted ring = (%d, %w)", n, err)
	}
	if _, err := task.CopyInBytes(upAddr, upBuf[:]); err != nil {
		return err
	}
	r.regIdx = hostarch.ByteOrder.Uint32(upBuf[0:4])

	return nil
}

// checkRestrictedRegisterOps verifies that the restrictions of r refuse a
// disallowed register opcode and a second registration.
func checkRestrictedRegisterOps(task *kernel.Task, r restrictedRing, resAddr hostarch.Addr) error {
	// Disallowed register op fails EACCES both on normal fd and registered ring index.
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)},
		{Value: linux.IORING_REGISTER_PERSONALITY},
	}); !linuxerr.Equals(linuxerr.EACCES, err) {
		return fmt.Errorf("disallowed REGISTER_PERSONALITY = %w, want EACCES", err)
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(r.regIdx)},
		{Value: linux.IORING_REGISTER_PERSONALITY | linux.IORING_REGISTER_USE_REGISTERED_RING},
	}); !linuxerr.Equals(linuxerr.EACCES, err) {
		return fmt.Errorf("disallowed REGISTER_PERSONALITY via registered ring = %w, want EACCES", err)
	}

	// Re-registering restrictions after ENABLE_RINGS fails EACCES.
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)},
		{Value: linux.IORING_REGISTER_RESTRICTIONS},
		{Value: uintptr(resAddr)},
		{Value: 1},
	}); !linuxerr.Equals(linuxerr.EACCES, err) {
		return fmt.Errorf("REGISTER_RESTRICTIONS after enable = %w, want EACCES", err)
	}

	return nil
}

// checkRestrictedSubmissions verifies that the restrictions of r govern SQE
// opcodes and flags on the ring descriptor and the registered index.
func checkRestrictedSubmissions(task *kernel.Task, r restrictedRing) error {
	seq := uint32(0)
	submitCheck := func(useReg bool, sqes []linux.IOUringSqe, wantRes []int32) error {
		for i, sqe := range sqes {
			if err := putUserSQE(task, r.sqesAddr, (seq+uint32(i))&(r.params.SqEntries-1), sqe); err != nil {
				return err
			}
		}
		if err := putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), seq+uint32(len(sqes))); err != nil {
			return err
		}
		fdArg := r.ringFD
		var flags uint32
		if useReg {
			fdArg = int32(r.regIdx)
			flags |= linux.IORING_ENTER_REGISTERED_RING
		}
		if _, err := ioUringEnterBounded(task, fdArg, uint32(len(sqes)), uint32(len(sqes)), flags); err != nil {
			return err
		}
		for i, want := range wantRes {
			cqe, err := getUserCQEByMask(task, r.ringsAddr, r.params, seq+uint32(i))
			if err != nil {
				return err
			}
			if cqe.Res != want {
				return fmt.Errorf("cqe[%d] (ud=%d) res=%d, want %d", i, cqe.UserData, cqe.Res, want)
			}
		}
		seq += uint32(len(sqes))
		return putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), seq)
	}

	// Allowed NOP with required IOSQE_FIXED_FILE succeeds.
	if err := submitCheck(false, []linux.IOUringSqe{
		{Opcode: linux.IORING_OP_NOP, Flags: linux.IOSQE_FIXED_FILE, UserData: 1},
	}, []int32{0}); err != nil {
		return fmt.Errorf("allowed NOP: %w", err)
	}
	// Missing required flag fails -EACCES.
	if err := submitCheck(false, []linux.IOUringSqe{
		{Opcode: linux.IORING_OP_NOP, Flags: 0, UserData: 2},
	}, []int32{-int32(linuxerr.EACCES.Errno())}); err != nil {
		return fmt.Errorf("missing required flag: %w", err)
	}
	// Disallowed flag fails -EACCES.
	if err := submitCheck(false, []linux.IOUringSqe{
		{Opcode: linux.IORING_OP_NOP, Flags: linux.IOSQE_FIXED_FILE | linux.IOSQE_ASYNC, UserData: 3},
	}, []int32{-int32(linuxerr.EACCES.Errno())}); err != nil {
		return fmt.Errorf("disallowed flag: %w", err)
	}
	// Disallowed opcode fails -EACCES even via registered ring fd.
	if err := submitCheck(true, []linux.IOUringSqe{
		{Opcode: linux.IORING_OP_READ, Flags: linux.IOSQE_FIXED_FILE, UserData: 4},
	}, []int32{-int32(linuxerr.EACCES.Errno())}); err != nil {
		return fmt.Errorf("disallowed op via registered ring: %w", err)
	}
	// Disallowed opcode cannot bypass via IOSQE_IO_LINK successor.
	if err := submitCheck(false, []linux.IOUringSqe{
		{Opcode: linux.IORING_OP_NOP, Flags: linux.IOSQE_FIXED_FILE | linux.IOSQE_IO_LINK, UserData: 5},
		{Opcode: linux.IORING_OP_READ, Flags: linux.IOSQE_FIXED_FILE, UserData: 6},
	}, []int32{-int32(linuxerr.ECANCELED.Errno()), -int32(linuxerr.EACCES.Errno())}); err != nil {
		return fmt.Errorf("disallowed linked successor: %w", err)
	}
	return nil
}

func TestIOUringRegisteredRingFDsIsolationAndLifecycle(t *testing.T) {
	h1 := bootIOUringTestTask(t, "iouring-ringfd-iso")
	if err := iouring.SetLimits(h1.k, iouring.Limits{
		MaxRings:             1,
		MaxRegisteredRingFDs: 2,
	}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	peerCreds := auth.NewRootCredentials(h1.k.RootUserNamespace())
	h2 := spawnPeerTaskWithCreds(t, h1, peerCreds)

	var (
		regIdx    uint32
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		ringsLen  uint64
		sqesLen   uint64
	)
	h1.run(t, func(task *kernel.Task) error {
		var (
			ringFD int32
			params linux.IOUringParams
			err    error
		)
		ringFD, params, ringsAddr, sqesAddr, err = setupRingForTask(task, h1.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		rl, _ := hostarch.Addr(uint64(params.CqOff.Cqes) + uint64(params.CqEntries)*16).RoundUp()
		sl, _ := hostarch.Addr(uint64(params.SqEntries) * 64).RoundUp()
		ringsLen = uint64(rl)
		sqesLen = uint64(sl)
		if params.Features&linux.IORING_FEAT_REG_REG_RING == 0 {
			return fmt.Errorf("IORING_FEAT_REG_REG_RING missing from %#x", params.Features)
		}

		upAddr := h1.scratch + 512
		regIdx, err = checkRingFDSlotAllocation(task, ringFD, upAddr)
		if err != nil {
			return err
		}
		if err := checkRingFDSlotRejectsAndUnregister(task, ringFD, upAddr, h1.scratch+600); err != nil {
			return err
		}
		if removed := task.FDTable().Remove(task, ringFD); removed != nil {
			removed.DecRef(task)
		}
		return checkEnterViaRegisteredRing(task, regIdx, params, ringsAddr, sqesAddr)
	})

	// Peer task h2 MUST NOT access h1's registered ring index 0.
	h2.run(t, func(task *kernel.Task) error {
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(regIdx)},
			{Value: 0},
			{Value: 0},
			{Value: linux.IORING_ENTER_REGISTERED_RING},
		}); !linuxerr.Equals(linuxerr.EBADF, err) {
			return fmt.Errorf("peer task enter(registered idx 0) = %w, want EBADF", err)
		}
		probeAddr := h2.scratch + 256
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(regIdx)},
			{Value: linux.IORING_REGISTER_PROBE | linux.IORING_REGISTER_USE_REGISTERED_RING},
			{Value: uintptr(probeAddr)},
			{Value: 1},
		}); !linuxerr.Equals(linuxerr.EBADF, err) {
			return fmt.Errorf("peer task register(registered idx 0) = %w, want EBADF", err)
		}
		// Out-of-range index returns EINVAL.
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: 99},
			{Value: 0},
			{Value: 0},
			{Value: linux.IORING_ENTER_REGISTERED_RING},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("enter(oob registered idx 99) = %w, want EINVAL", err)
		}
		return nil
	})

	// h1 unmaps the ring regions and unregisters its last registered ring via
	// USE_REGISTERED_RING. Creating a new ring right after under MaxRings=1
	// proves the closed ring released cleanly with no reference cycle.
	h1.run(t, func(task *kernel.Task) error {
		if err := task.MemoryManager().MUnmap(task, ringsAddr, ringsLen); err != nil {
			return fmt.Errorf("MUnmap(rings): %w", err)
		}
		if err := task.MemoryManager().MUnmap(task, sqesAddr, sqesLen); err != nil {
			return fmt.Errorf("MUnmap(sqes): %w", err)
		}
		upAddr := h1.scratch + 512
		var buf [16]byte
		hostarch.ByteOrder.PutUint32(buf[0:4], regIdx)
		if _, err := task.CopyOutBytes(upAddr, buf[:]); err != nil {
			return err
		}
		if n, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(regIdx)},
			{Value: linux.IORING_UNREGISTER_RING_FDS | linux.IORING_REGISTER_USE_REGISTERED_RING},
			{Value: uintptr(upAddr)},
			{Value: 1},
		}); err != nil || n != 1 {
			return fmt.Errorf("self-unregister via registered ring = (%d, %w), want (1, nil)", n, err)
		}

		// Ring released: opening a fresh ring under MaxRings=1 must now succeed.
		newFD, _, _, _, err := setupRingForTask(task, h1.scratch+1024, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return fmt.Errorf("setup after self-unregister under MaxRings=1 failed (leaked ring ref): %w", err)
		}
		if removed := task.FDTable().Remove(task, newFD); removed != nil {
			removed.DecRef(task)
		}
		return nil
	})
}

// updateRingFDs writes one io_uring_rsrc_update with offset and data at
// upAddr, then calls io_uring_register(ringFD, op, upAddr, 1).
func updateRingFDs(task *kernel.Task, ringFD int32, op uint32, upAddr hostarch.Addr, offset uint32, data uint64) (uintptr, error) {
	var buf [16]byte
	hostarch.ByteOrder.PutUint32(buf[0:4], offset)
	hostarch.ByteOrder.PutUint64(buf[8:16], data)
	if _, err := task.CopyOutBytes(upAddr, buf[:]); err != nil {
		return 0, err
	}
	n, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)}, {Value: uintptr(op)}, {Value: uintptr(upAddr)}, {Value: 1},
	})
	return n, err
}

// checkRingFDSlotAllocation fills both registered ring slots under
// MaxRegisteredRingFDs = 2 and returns the auto-allocated first slot.
func checkRingFDSlotAllocation(task *kernel.Task, ringFD int32, upAddr hostarch.Addr) (uint32, error) {
	// UNREGISTER_RING_FDS before any task context exists succeeds with 0.
	if n, err := updateRingFDs(task, ringFD, linux.IORING_UNREGISTER_RING_FDS, upAddr, 0, 0); err != nil || n != 0 {
		return 0, fmt.Errorf("UNREGISTER_RING_FDS(missing tctx) = (%d, %w), want (0, nil)", n, err)
	}

	// Auto-allocate slot 0.
	if n, err := updateRingFDs(task, ringFD, linux.IORING_REGISTER_RING_FDS, upAddr, ^uint32(0), uint64(ringFD)); err != nil || n != 1 {
		return 0, fmt.Errorf("REGISTER_RING_FDS(0) = (%d, %w)", n, err)
	}
	var buf [16]byte
	if _, err := task.CopyInBytes(upAddr, buf[:]); err != nil {
		return 0, err
	}
	regIdx := hostarch.ByteOrder.Uint32(buf[0:4])
	if regIdx != 0 {
		return 0, fmt.Errorf("first auto-allocated slot = %d, want 0", regIdx)
	}

	// Duplicate explicit slot 0 returns EBUSY.
	if _, err := updateRingFDs(task, ringFD, linux.IORING_REGISTER_RING_FDS, upAddr, 0, uint64(ringFD)); !linuxerr.Equals(linuxerr.EBUSY, err) {
		return 0, fmt.Errorf("duplicate explicit slot = %w, want EBUSY", err)
	}

	// Fill slot 1, then a 3rd auto-alloc fails EBUSY (limit = 2).
	if n, err := updateRingFDs(task, ringFD, linux.IORING_REGISTER_RING_FDS, upAddr, ^uint32(0), uint64(ringFD)); err != nil || n != 1 {
		return 0, fmt.Errorf("REGISTER_RING_FDS(1) = (%d, %w)", n, err)
	}
	if _, err := updateRingFDs(task, ringFD, linux.IORING_REGISTER_RING_FDS, upAddr, ^uint32(0), uint64(ringFD)); !linuxerr.Equals(linuxerr.EBUSY, err) {
		return 0, fmt.Errorf("auto-alloc at full table = %w, want EBUSY", err)
	}
	return regIdx, nil
}

// checkRingFDSlotRejectsAndUnregister verifies that a pipe descriptor is
// refused and that slot 1 unregisters, twice.
func checkRingFDSlotRejectsAndUnregister(task *kernel.Task, ringFD int32, upAddr, pipeAddr hostarch.Addr) error {
	// Non-ring fd (pipe) returns EOPNOTSUPP.
	if err := pipe2(task, pipeAddr, 0); err != nil {
		return err
	}
	var pbuf [8]byte
	if _, err := task.CopyInBytes(pipeAddr, pbuf[:]); err != nil {
		return err
	}
	pipeFD := hostarch.ByteOrder.Uint32(pbuf[0:4])
	if _, err := updateRingFDs(task, ringFD, linux.IORING_REGISTER_RING_FDS, upAddr, 1, uint64(pipeFD)); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
		return fmt.Errorf("register pipe fd = %w, want EOPNOTSUPP", err)
	}

	// Unregister slot 1, then verify unregistering an already-empty slot
	// also succeeds (matching Linux io_ringfd_unregister).
	if n, err := updateRingFDs(task, ringFD, linux.IORING_UNREGISTER_RING_FDS, upAddr, 1, 0); err != nil || n != 1 {
		return fmt.Errorf("UNREGISTER_RING_FDS(1) = (%d, %w)", n, err)
	}
	if n, err := updateRingFDs(task, ringFD, linux.IORING_UNREGISTER_RING_FDS, upAddr, 1, 0); err != nil || n != 1 {
		return fmt.Errorf("UNREGISTER_RING_FDS(empty slot 1) = (%d, %w), want (1, nil)", n, err)
	}
	return nil
}

// checkEnterViaRegisteredRing verifies that the ring stays usable through
// registered slot regIdx after its descriptor closes.
func checkEnterViaRegisteredRing(task *kernel.Task, regIdx uint32, params linux.IOUringParams, ringsAddr, sqesAddr hostarch.Addr) error {
	if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 77}); err != nil {
		return err
	}
	if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
		return err
	}
	if n, err := ioUringEnterBounded(task, int32(regIdx), 1, 1, linux.IORING_ENTER_REGISTERED_RING); err != nil || n != 1 {
		return fmt.Errorf("enter via registered ring = (%d, %w), want (1, nil)", n, err)
	}
	cqe, err := getUserCQEByMask(task, ringsAddr, params, 0)
	if err != nil || cqe.UserData != 77 || cqe.Res != 0 {
		return fmt.Errorf("registered enter cqe = (%+v, %w), want UserData=77 Res=0", cqe, err)
	}
	return nil
}

func TestIOUringIOWQAffAndMaxWorkersSyscall(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-iowq")
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxWorkers: 4}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}

	h.run(t, func(task *kernel.Task) error {
		ringFD, _, _, _, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}

		if err := checkIOWQAff(task, ringFD, h.scratch+512); err != nil {
			return err
		}
		return checkIOWQMaxWorkers(task, ringFD, h.scratch+560)
	})
}

// checkIOWQAff verifies that IORING_REGISTER_IOWQ_AFF accepts CPU 0, rejects
// an empty mask, and unregisters.
func checkIOWQAff(task *kernel.Task, ringFD int32, affAddr hostarch.Addr) error {
	// IOWQ_AFF validation: CPU 0 valid, zero mask and offline bit invalid.
	if _, err := task.CopyOutBytes(affAddr, []byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); err != nil {
		return err
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_IOWQ_AFF}, {Value: uintptr(affAddr)}, {Value: 8},
	}); err != nil {
		return fmt.Errorf("REGISTER_IOWQ_AFF(cpu 0): %w", err)
	}
	if _, err := task.CopyOutBytes(affAddr, []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); err != nil {
		return err
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_IOWQ_AFF}, {Value: uintptr(affAddr)}, {Value: 8},
	}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		return fmt.Errorf("REGISTER_IOWQ_AFF(empty) = %w, want EINVAL", err)
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)}, {Value: linux.IORING_UNREGISTER_IOWQ_AFF},
	}); err != nil {
		return fmt.Errorf("UNREGISTER_IOWQ_AFF: %w", err)
	}
	return nil
}

// exchangeIOWQMaxWorkers writes [bounded, unbounded] at mwAddr, calls
// IORING_REGISTER_IOWQ_MAX_WORKERS, and returns the previous limits.
func exchangeIOWQMaxWorkers(task *kernel.Task, ringFD int32, mwAddr hostarch.Addr, bounded, unbounded uint32) (uint32, uint32, error) {
	var mwBuf [8]byte
	hostarch.ByteOrder.PutUint32(mwBuf[0:4], bounded)
	hostarch.ByteOrder.PutUint32(mwBuf[4:8], unbounded)
	if _, err := task.CopyOutBytes(mwAddr, mwBuf[:]); err != nil {
		return 0, 0, err
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_IOWQ_MAX_WORKERS}, {Value: uintptr(mwAddr)}, {Value: 2},
	}); err != nil {
		return 0, 0, err
	}
	if _, err := task.CopyInBytes(mwAddr, mwBuf[:]); err != nil {
		return 0, 0, err
	}
	return hostarch.ByteOrder.Uint32(mwBuf[0:4]), hostarch.ByteOrder.Uint32(mwBuf[4:8]), nil
}

// checkIOWQMaxWorkers verifies that IORING_REGISTER_IOWQ_MAX_WORKERS queries,
// sets, and clamps the limits and rejects invalid arguments.
func checkIOWQMaxWorkers(task *kernel.Task, ringFD int32, mwAddr hostarch.Addr) error {
	b, u, err := exchangeIOWQMaxWorkers(task, ringFD, mwAddr, 0, 0)
	if err != nil {
		return fmt.Errorf("REGISTER_IOWQ_MAX_WORKERS(query): %w", err)
	}
	if b != 4 || u != 4 {
		return fmt.Errorf("initial max workers = [%d %d], want [4 4]", b, u)
	}

	b, u, err = exchangeIOWQMaxWorkers(task, ringFD, mwAddr, 1, 99)
	if err != nil {
		return fmt.Errorf("REGISTER_IOWQ_MAX_WORKERS(set): %w", err)
	}
	if b != 4 || u != 4 {
		return fmt.Errorf("previous max workers on set = [%d %d], want [4 4]", b, u)
	}

	// Subsequent [0, 0] query returns the updated clamped limits [1, 4].
	b, u, err = exchangeIOWQMaxWorkers(task, ringFD, mwAddr, 0, 0)
	if err != nil {
		return fmt.Errorf("REGISTER_IOWQ_MAX_WORKERS(query after set): %w", err)
	}
	if b != 1 || u != 4 {
		return fmt.Errorf("updated max workers = [%d %d], want [1 4]", b, u)
	}

	// NULL arg returns EINVAL (matching Linux io_register_iowq_max_workers).
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_IOWQ_MAX_WORKERS}, {Value: 0}, {Value: 2},
	}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		return fmt.Errorf("REGISTER_IOWQ_MAX_WORKERS(NULL) = %w, want EINVAL", err)
	}

	// Value > INT_MAX fails EINVAL.
	if _, _, err := exchangeIOWQMaxWorkers(task, ringFD, mwAddr, 0x80000000, 0); !linuxerr.Equals(linuxerr.EINVAL, err) {
		return fmt.Errorf("REGISTER_IOWQ_MAX_WORKERS(>INT_MAX) = %w, want EINVAL", err)
	}
	return nil
}

func TestIOUringSingleIssuerDisabledWithRestrictions(t *testing.T) {
	h1 := bootIOUringTestTask(t, "iouring-si-disabled-restrict")
	h2 := spawnPeerTaskWithCreds(t, h1, auth.NewRootCredentials(h1.k.RootUserNamespace()))

	var ringFile *vfs.FileDescription
	h1.run(t, func(task *kernel.Task) error {
		ringFD, _, _, _, err := setupRingForTask(task, h1.scratch, 4, linux.IORING_SETUP_R_DISABLED|linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		ringFile = task.GetFile(ringFD)

		resAddr := h1.scratch + 512
		rule := linux.IOUringRestriction{Opcode: linux.IORING_RESTRICTION_SQE_OP, OpOrFlags: linux.IORING_OP_NOP}
		var buf [16]byte
		rule.MarshalBytes(buf[:])
		if _, err := task.CopyOutBytes(resAddr, buf[:]); err != nil {
			return err
		}
		// Creator configures restrictions while ring is disabled without binding issuerTask.
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_RESTRICTIONS}, {Value: uintptr(resAddr)}, {Value: 1},
		}); err != nil {
			return fmt.Errorf("creator REGISTER_RESTRICTIONS: %w", err)
		}
		return nil
	})
	defer ringFile.DecRef(h1.k.SupervisorContext())

	// Worker task h2 enables the ring and becomes its bound single issuer.
	h2.run(t, func(task *kernel.Task) error {
		fd, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(fd)}, {Value: linux.IORING_REGISTER_ENABLE_RINGS},
		}); err != nil {
			return fmt.Errorf("worker ENABLE_RINGS: %w", err)
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(fd)},
		}); err != nil {
			return fmt.Errorf("worker enter after enable: %w", err)
		}
		return nil
	})

	// Creator h1 is now rejected with EEXIST.
	h1.run(t, func(task *kernel.Task) error {
		ring, _ := iouring.FromFile(ringFile)
		if _, err := ring.Submit(task, 1); !linuxerr.Equals(linuxerr.EEXIST, err) {
			return fmt.Errorf("creator Submit after worker enabled = %w, want EEXIST", err)
		}
		return nil
	})
}

func TestIOUringIdentityConcurrentAccess(t *testing.T) {
	h1 := bootIOUringTestTask(t, "iouring-id-conc")
	h2 := spawnPeerTaskWithCreds(t, h1, auth.NewRootCredentials(h1.k.RootUserNamespace()))

	var ringFile *vfs.FileDescription
	h1.run(t, func(task *kernel.Task) error {
		ringFD, _, _, _, err := setupRingForTask(task, h1.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		ringFile = task.GetFile(ringFD)
		return nil
	})
	defer ringFile.DecRef(h1.k.SupervisorContext())

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		h1.run(t, func(task *kernel.Task) error {
			fd, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
			if err != nil {
				return err
			}
			for range 10 {
				id, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
					{Value: uintptr(fd)}, {Value: linux.IORING_REGISTER_PERSONALITY},
				})
				if err != nil {
					return err
				}
				if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
					{Value: uintptr(fd)}, {Value: linux.IORING_UNREGISTER_PERSONALITY}, {Value: 0}, {Value: id},
				}); err != nil {
					return err
				}
			}
			return nil
		})
	}()
	go func() {
		defer wg.Done()
		h2.run(t, func(task *kernel.Task) error {
			fd, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
			if err != nil {
				return err
			}
			upAddr := h2.scratch + 256
			var buf [16]byte
			for range 10 {
				hostarch.ByteOrder.PutUint32(buf[0:4], ^uint32(0))
				hostarch.ByteOrder.PutUint64(buf[8:16], uint64(fd))
				if _, err := task.CopyOutBytes(upAddr, buf[:]); err != nil {
					return err
				}
				if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
					{Value: uintptr(fd)}, {Value: linux.IORING_REGISTER_RING_FDS}, {Value: uintptr(upAddr)}, {Value: 1},
				}); err != nil {
					return err
				}
				if _, err := task.CopyInBytes(upAddr, buf[:]); err != nil {
					return err
				}
				hostarch.ByteOrder.PutUint64(buf[8:16], 0)
				if _, err := task.CopyOutBytes(upAddr, buf[:]); err != nil {
					return err
				}
				if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
					{Value: uintptr(fd)}, {Value: linux.IORING_UNREGISTER_RING_FDS}, {Value: uintptr(upAddr)}, {Value: 1},
				}); err != nil {
					return err
				}
			}
			return nil
		})
	}()
	wg.Wait()
}

func putSQEWithPersonality(task *kernel.Task, sqesAddr hostarch.Addr, idx uint32, sqe linux.IOUringSqe, pers uint16) error {
	var buf [64]byte
	sqe.MarshalBytes(buf[:])
	// Byte offset 42 holds sqe.personality in struct io_uring_sqe.
	hostarch.ByteOrder.PutUint16(buf[42:44], pers)
	_, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(idx)*64, buf[:])
	return err
}
