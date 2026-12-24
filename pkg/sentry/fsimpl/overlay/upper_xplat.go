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

import "z.gfire.dev/gvx/pkg/sentry/vfs"

// readOnlyImage is implemented by a file system that mounts a read-only image,
// such as the ext4 image of an Android guest.
type readOnlyImage interface {
	ReadOnlyImage() bool
}

// isReadOnlyImage reports whether impl, the implementation of a file system,
// mounts a read-only image. An upper layer takes writes, so the overlay refuses
// such an upper layer. The rule applies to every mount, also an internal one.
func isReadOnlyImage(impl any) bool {
	ro, ok := impl.(readOnlyImage)
	return ok && ro.ReadOnlyImage()
}

// UpperRoot returns the writable upper root VirtualDentry of an overlay
// filesystem with an extra reference owned by the caller. It returns false when
// fs is not an overlay filesystem or has no upper layer.
func UpperRoot(fs *vfs.Filesystem) (vfs.VirtualDentry, bool) {
	if fs == nil {
		return vfs.VirtualDentry{}, false
	}
	ovfs, ok := fs.Impl().(*filesystem)
	if !ok || !ovfs.opts.UpperRoot.Ok() {
		return vfs.VirtualDentry{}, false
	}
	ovfs.opts.UpperRoot.IncRef()
	return ovfs.opts.UpperRoot, true
}

// HasLayerFilesystemType reports whether fs is an overlay filesystem whose
// upper layer or any lower layer (recursively through nested overlays) uses a
// filesystem type with the given name.
func HasLayerFilesystemType(fs *vfs.Filesystem, name string) bool {
	if fs == nil {
		return false
	}
	ovfs, ok := fs.Impl().(*filesystem)
	if !ok {
		return false
	}
	if vdHasLayerType(ovfs.opts.UpperRoot, name) {
		return true
	}
	for _, lower := range ovfs.opts.LowerRoots {
		if vdHasLayerType(lower, name) {
			return true
		}
	}
	return false
}

func vdHasLayerType(vd vfs.VirtualDentry, name string) bool {
	if !vd.Ok() || vd.Mount() == nil {
		return false
	}
	layerFS := vd.Mount().Filesystem()
	if layerFS == nil {
		return false
	}
	if layerFS.FilesystemType().Name() == name {
		return true
	}
	return HasLayerFilesystemType(layerFS, name)
}

// userMountUpperFSNames lists the filesystem type names that a guest overlay
// mount accepts for its upper layer.
//
// WHY: An upper layer must store whiteouts (character device 0:0) and the
// overlay xattrs. These filesystems do both:
//   - "tmpfs" and "9p" are the upstream choices.
//   - "ext4" is the name of the ext4lite volume filesystem. It keeps
//     device nodes and every xattr namespace in its image.
//   - "hostfs" keeps device nodes and trusted.* xattrs in the .gvx_meta
//     table beside the host files.
//
// This package cannot import ext4lite or hostfs, so the names are literals.
// The overlay upper tests in e2e fail when a filesystem changes its name.
var userMountUpperFSNames = map[string]bool{
	"tmpfs":  true,
	"9p":     true,
	"ext4":   true,
	"hostfs": true,
}

// isUserMountUpperFS reports whether a guest overlay mount may use a
// filesystem of this type name as its upper layer.
func isUserMountUpperFS(fsName string) bool {
	return userMountUpperFSNames[fsName]
}

// isInodeIdentifiedLayerFS reports whether a layer filesystem gives all names
// of a file one Landlock identity via DentryImpl.LandlockSlot.
func isInodeIdentifiedLayerFS(fsName string) bool {
	switch fsName {
	case "tmpfs", "9p", "erofs", "ext4", "hostfs":
		return true
	default:
		return false
	}
}
