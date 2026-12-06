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

package overlay

import (
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func TestOverlayBenignMountOptions(t *testing.T) {
	mf := newSavableMemoryFile(t)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	sctx, _ := newSavableOverlayContext(t, mf, creds)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(sctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType("tmpfs", tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType("overlay", FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	mntns, err := vfsObj.NewMountNamespace(sctx, creds, "", "tmpfs", &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	defer mntns.DecRef(sctx)
	root := mntns.Root(sctx)
	defer root.DecRef(sctx)

	for _, dir := range []string{"/lower", "/upper", "/work"} {
		pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(dir)}
		if err := vfsObj.MkdirAt(sctx, creds, &pop, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			t.Fatalf("MkdirAt(%s): %v", dir, err)
		}
	}

	mountCtx := vfs.WithMountNamespace(vfs.WithRoot(sctx, root), mntns)
	base := "lowerdir=/lower,upperdir=/upper,workdir=/work"

	for _, opt := range []string{
		"index=off",
		"redirect_dir=off",
		"redirect_dir=nofollow",
		"metacopy=off",
		"xino=off",
		"xino=auto",
		"volatile",
		"index=off,redirect_dir=off,metacopy=off,xino=off,volatile",
	} {
		t.Run("accept/"+opt, func(t *testing.T) {
			fs, d, err := FilesystemType{}.GetFilesystem(mountCtx, vfsObj, creds, "overlay", vfs.GetFilesystemOptions{
				Data: base + "," + opt,
			})
			if err != nil {
				t.Fatalf("GetFilesystem(%s) failed: %v", opt, err)
			}
			d.DecRef(mountCtx)
			fs.DecRef(mountCtx)
		})
	}

	for _, opt := range []string{
		"index=on",
		"index=",
		"redirect_dir=on",
		"redirect_dir=follow",
		"metacopy=on",
		"xino=on",
		"volatile=1",
		"unknown_opt=off",
	} {
		t.Run("reject/"+opt, func(t *testing.T) {
			fs, d, err := FilesystemType{}.GetFilesystem(mountCtx, vfsObj, creds, "overlay", vfs.GetFilesystemOptions{
				Data: base + "," + opt,
			})
			if err == nil {
				d.DecRef(mountCtx)
				fs.DecRef(mountCtx)
				t.Fatalf("GetFilesystem(%s) succeeded, want EINVAL", opt)
			}
			if !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Fatalf("GetFilesystem(%s) = %v, want EINVAL", opt, err)
			}
		})
	}
}
