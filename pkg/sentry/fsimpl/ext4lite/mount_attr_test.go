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

package ext4lite

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const mountRaceTarget = "target"

func (e *env) setMountReadOnly(ro bool) error {
	set, clr := &vfs.MountOptions{ReadOnly: ro}, &vfs.MountOptions{ReadOnly: !ro}
	return e.vfsObj.SetMountAttrAt(e.ctx, e.creds, e.pop("/"), set, clr, 0, false)
}

type mountRaceCase struct {
	name          string
	flags         uint32
	mutate        func(*env) error
	before, after linux.Statx
}

func TestMountSetattrReadOnlyRace(t *testing.T) {
	empty := linux.Statx{Mode: linux.S_IFREG | 0o644}
	original := linux.Statx{Mode: linux.S_IFREG | 0o644, Size: 4}
	truncated := linux.Statx{Mode: linux.S_IFREG | 0o755}
	privileged := linux.Statx{Mode: truncated.Mode | linux.S_ISUID | linux.S_ISGID, Size: original.Size}
	tests := []mountRaceCase{
		{name: "MkdirAt", mutate: func(e *env) error { return e.mkdir(mountRaceTarget) }, after: linux.Statx{Mode: linux.S_IFDIR | 0o755}},
		{name: "OpenAt(O_CREAT|O_WRONLY)", flags: linux.O_CREAT | linux.O_WRONLY, after: empty},
		{name: "OpenAt(O_CREAT|O_RDONLY)", flags: linux.O_CREAT | linux.O_RDONLY, after: empty},
		{name: "OpenAt(O_RDONLY|O_TRUNC)", flags: linux.O_RDONLY | linux.O_TRUNC, before: privileged, after: truncated},
		{name: "OpenAt(O_WRONLY|O_TRUNC)", flags: linux.O_WRONLY | linux.O_TRUNC, before: privileged, after: truncated},
		{name: "OpenAt(O_TMPFILE)", flags: linux.O_TMPFILE | linux.O_DIRECTORY | linux.O_WRONLY},
		{name: "SetStatAt", before: original, after: linux.Statx{Mode: linux.S_IFREG | 0o600, Size: 4}, mutate: func(e *env) error {
			return e.setStat(mountRaceTarget, linux.Statx{Mask: linux.STATX_MODE, Mode: 0o600})
		}},
		{name: "UnlinkAt", mutate: func(e *env) error { return e.unlink(mountRaceTarget) }, before: original},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			free := volFreeInodes(e.vol)
			for i := range 26 {
				tc.prepare(e)
				want := tc.before
				if e.tryMountMutation(t, i, func() (*vfs.FileDescription, error) { return tc.run(e) }) {
					want = tc.after
				}
				e.checkMountRaceTarget(t, want)
				if err := e.setMountReadOnly(false); err != nil {
					t.Fatalf("read-write remount: %v", err)
				}
				e.removeMountRaceTarget(t, want.Mode)
				if got := volFreeInodes(e.vol); got != free {
					t.Fatalf("free inodes after closing and removing the target = %d, want %d", got, free)
				}
			}
		})
	}
}

func (tc mountRaceCase) prepare(e *env) {
	e.t.Helper()
	if tc.before.Mode == 0 {
		return
	}
	e.writeFile(mountRaceTarget, []byte("data"))
	if tc.flags&linux.O_TRUNC != 0 {
		// Truncation and clearing the set-ID bits must either both happen
		// or both be rejected when the remount wins.
		if err := e.setStat(mountRaceTarget, linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID, UID: 1000, GID: 1000}); err != nil {
			e.t.Fatalf("chown truncate target: %v", err)
		}
		if err := e.setStat(mountRaceTarget, linux.Statx{Mask: linux.STATX_MODE, Mode: tc.before.Mode & 0o7777}); err != nil {
			e.t.Fatalf("chmod truncate target: %v", err)
		}
	}
}

func (tc mountRaceCase) run(e *env) (*vfs.FileDescription, error) {
	if tc.mutate != nil {
		return nil, tc.mutate(e)
	}
	if tc.flags&linux.O_TMPFILE != 0 {
		return e.open("/", tc.flags, 0o644)
	}
	creds := e.creds
	if tc.flags&linux.O_TRUNC != 0 {
		creds = userCreds(1000, 1000)
	}
	return e.vfsObj.OpenAt(e.ctx, creds, e.fpop(mountRaceTarget), &vfs.OpenOptions{Flags: tc.flags, Mode: 0o644})
}

func (e *env) tryMountMutation(t *testing.T, iteration int, mutate func() (*vfs.FileDescription, error)) bool {
	t.Helper()
	// Check both ordered outcomes before racing the two operations.
	applied := iteration != 0
	if iteration < 2 {
		if err := e.setMountReadOnly(!applied); err != nil {
			t.Fatal(err)
		}
		fd, err := mutate()
		if fd != nil {
			fd.DecRef(e.ctx)
		}
		if applied {
			if err != nil {
				t.Fatalf("mutation before read-only remount: %v", err)
			}
		} else {
			wantErrno(t, "mutation after read-only remount", err, linuxerr.EROFS)
		}
	} else {
		applied = e.raceMountReadOnly(t, mutate)
	}
	if err := e.setMountReadOnly(true); err != nil {
		t.Fatalf("read-only remount after closing all descriptions: %v", err)
	}
	return applied
}

func (e *env) raceMountReadOnly(t *testing.T, mutate func() (*vfs.FileDescription, error)) bool {
	t.Helper()
	start := make(chan struct{})
	remount := make(chan error, 1)
	go func() {
		<-start
		remount <- e.setMountReadOnly(true)
	}()
	close(start)
	fd, err := mutate()
	roErr := <-remount
	// Keep writable descriptions open until the competing remount returns.
	if fd != nil {
		writable := fd.IsWritable()
		fd.DecRef(e.ctx)
		if writable && roErr == nil {
			t.Fatal("read-only remount succeeded while a writable description was open")
		}
	}
	if roErr != nil {
		wantErrno(t, "racing read-only remount", roErr, linuxerr.EBUSY)
	}
	if err != nil {
		wantErrno(t, "racing mutation", err, linuxerr.EROFS)
		if roErr != nil {
			t.Fatalf("mutation returned EROFS, but remount failed: %v", roErr)
		}
	}
	return err == nil
}

func (e *env) checkMountRaceTarget(t *testing.T, want linux.Statx) {
	t.Helper()
	if want.Mode == 0 {
		_, err := e.stat(mountRaceTarget)
		wantErrno(t, "stat after mutation", err, linuxerr.ENOENT)
		return
	}
	got := e.mustStat(mountRaceTarget)
	if got.Mode != want.Mode || (want.Mode&linux.S_IFMT == linux.S_IFREG && got.Size != want.Size) {
		t.Fatalf("target mode=%#o size=%d, want mode=%#o size=%d", got.Mode, got.Size, want.Mode, want.Size)
	}
}

func (e *env) removeMountRaceTarget(t *testing.T, mode uint16) {
	t.Helper()
	var err error
	switch mode & linux.S_IFMT {
	case linux.S_IFDIR:
		err = e.rmdir(mountRaceTarget)
	case linux.S_IFREG:
		err = e.unlink(mountRaceTarget)
	}
	if err != nil {
		t.Fatalf("remove race target: %v", err)
	}
}

// pauseMountRaceRelease stops the opening goroutine at the unlock after inode
// allocation but before file description initialization.
type pauseMountRaceRelease struct {
	*vfs.Mount
	unlocked, resume chan struct{}
}

func (p pauseMountRaceRelease) DecRef(ctx context.Context) {
	close(p.unlocked)
	<-p.resume
	p.Mount.DecRef(ctx)
}

func TestMountSetattrDuringCreateFDInit(t *testing.T) {
	for _, tc := range []mountRaceCase{
		{name: "create-writable", flags: linux.O_CREAT | linux.O_WRONLY, after: linux.Statx{Mode: linux.S_IFREG | 0o644}},
		{name: "create-readonly", flags: linux.O_CREAT | linux.O_RDONLY, after: linux.Statx{Mode: linux.S_IFREG | 0o644}},
		{name: "tmpfile", flags: linux.O_TMPFILE | linux.O_DIRECTORY | linux.O_WRONLY},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			free := volFreeInodes(e.vol)
			e.checkCreateWriterHandoff(t, tc)
			if tc.flags&linux.O_TMPFILE != 0 {
				if got := volFreeInodes(e.vol); got != free {
					t.Fatalf("free inodes after closing tmpfile = %d, want %d", got, free)
				}
			}
		})
	}
}

func (e *env) checkCreateWriterHandoff(t *testing.T, tc mountRaceCase) {
	t.Helper()
	pause := pauseMountRaceRelease{e.root.Mount(), make(chan struct{}), make(chan struct{})}
	pause.IncRef()
	e.fs.mu.Lock()
	e.fs.pending = append(e.fs.pending, pause)
	// Leave the reference for the OpenAt unlock to drop.
	e.fs.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		fd, err := tc.run(e)
		if fd != nil {
			fd.DecRef(e.ctx)
		}
		done <- err
	}()
	select {
	case <-pause.unlocked:
	case err := <-done:
		close(pause.resume)
		t.Fatalf("open completed before the create handoff: %v", err)
	}
	roErr := e.setMountReadOnly(true)
	close(pause.resume)
	openErr := <-done
	wantErrno(t, "remount before file description init", roErr, linuxerr.EBUSY)
	if openErr != nil {
		t.Fatalf("open after create handoff: %v", openErr)
	}
	if err := e.setMountReadOnly(true); err != nil {
		t.Fatalf("read-only remount after create closes: %v", err)
	}
	e.checkMountRaceTarget(t, tc.after)
}
