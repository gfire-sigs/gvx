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
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/bpfmap"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// Offsets of the fields of union bpf_attr for BPF_OBJ_PIN and BPF_OBJ_GET. Each field
// is little endian.
const (
	// bpfAttrObjPath is the pointer to the zero-ended path, a uint64.
	bpfAttrObjPath = 0
	// bpfAttrObjFD is the descriptor that BPF_OBJ_PIN pins. BPF_OBJ_GET needs zero
	// here. It is a uint32.
	bpfAttrObjFD = 8
	// bpfAttrObjFlags holds the file flags, a uint32.
	bpfAttrObjFlags = 12
)

// bpfPinMode is the mode of a pinned object before the umask of the task.
const bpfPinMode = linux.FileMode(0o600)

// The kind names that BPFObjectRef.Kind returns.
const (
	bpfKindNameMap  = "map"
	bpfKindNameProg = "prog"
)

// Kind returns the kind name of o. It implements sys.BPFObjectRef.
func (o *bpfObject) Kind() string {
	if o.kind == bpfKindMap {
		return bpfKindNameMap
	}
	return bpfKindNameProg
}

// IncRef adds one reference to o. It implements sys.BPFObjectRef.
func (o *bpfObject) IncRef() {
	o.get()
}

// DecRef drops one reference to o. It implements sys.BPFObjectRef. The last reference
// removes o from its table, and it takes the table lock. The kernfs lock fs.mu may be
// held when the last DecRef of a node runs. So the lock order is fs.mu, then the table
// lock, then a map lock. No table or map lock encloses a kernfs call.
func (o *bpfObject) DecRef(context.Context) {
	o.put()
}

// bpfSplitPinPath splits the path of BPF_OBJ_PIN into the directory and the name of the
// new file. The name must not be empty, ".", or "..". A path with a trailing slash has an
// empty name, so it gives EINVAL. A relative path keeps its directory relative.
func bpfSplitPinPath(pathname string) (string, string, error) {
	i := strings.LastIndexByte(pathname, '/')
	name := pathname[i+1:]
	if name == "" || name == "." || name == ".." {
		return "", "", linuxerr.EINVAL
	}
	switch {
	case i < 0:
		return ".", name, nil
	case i == 0:
		return "/", name, nil
	default:
		return pathname[:i], name, nil
	}
}

// bpfObjPinXplat runs BPF_OBJ_PIN. It pins the object of the descriptor at the path, with
// mode 0600 without the umask of the task. The pin keeps one reference to the object. The
// caller keeps that reference on error.
func bpfObjPinXplat(t *kernel.Task, attr []byte) (uintptr, error) {
	if bpfAttrU32(attr, bpfAttrObjFlags) != 0 {
		return 0, linuxerr.EINVAL
	}
	pathname, err := t.CopyInString(bpfAttrAddr(attr, bpfAttrObjPath), linux.PATH_MAX)
	if err != nil {
		return 0, err
	}
	dirPath, name, err := bpfSplitPinPath(pathname)
	if err != nil {
		return 0, err
	}
	dirOp, err := getTaskPathOperation(t, linux.AT_FDCWD, fspath.Parse(dirPath), disallowEmptyPath, followFinalSymlink, 0)
	if err != nil {
		return 0, err
	}
	defer dirOp.Release(t)
	o, err := getBPFObject(t, bpfAttrFD(attr, bpfAttrObjFD), bpfAnyKind)
	if err != nil {
		return 0, err
	}
	mode := bpfPinMode &^ linux.FileMode(t.FSContext().Umask())
	if err := sys.PinBPFObject(t, t.Kernel().VFS(), t.Credentials(), sys.BPFPinFile{Dir: &dirOp.pop, Name: name, Mode: mode}, o); err != nil {
		o.put()
		return 0, err
	}
	return 0, nil
}

// bpfObjGetAccess returns the open mode and the access types that BPF_OBJ_GET uses for
// the file flags. Flags 0 ask for read and write, BPF_F_RDONLY asks for read, and
// BPF_F_WRONLY asks for write. Other flags give EINVAL.
func bpfObjGetAccess(flags uint32) (uint32, vfs.AccessTypes, error) {
	switch flags {
	case 0:
		return uint32(linux.O_RDWR), vfs.MayRead | vfs.MayWrite, nil
	case bpfmap.FlagRDOnly:
		return uint32(linux.O_RDONLY), vfs.MayRead, nil
	case bpfmap.FlagWROnly:
		return uint32(linux.O_WRONLY), vfs.MayWrite, nil
	}
	return 0, 0, linuxerr.EINVAL
}

// bpfObjGetXplat runs BPF_OBJ_GET. It returns a new descriptor of the object at the path.
// The flags select the permission check of the path. A map descriptor has the access mode
// of the flags. A program descriptor has read and write access whatever the flags are. The
// descriptor takes its own reference to the object.
func bpfObjGetXplat(t *kernel.Task, attr []byte) (uintptr, error) {
	if bpfAttrFD(attr, bpfAttrObjFD) != 0 {
		return 0, linuxerr.EINVAL
	}
	flags := bpfAttrU32(attr, bpfAttrObjFlags)
	mode, ats, err := bpfObjGetAccess(flags)
	if err != nil {
		return 0, err
	}
	pathname, err := t.CopyInString(bpfAttrAddr(attr, bpfAttrObjPath), linux.PATH_MAX)
	if err != nil {
		return 0, err
	}
	pathOp, err := getTaskPathOperation(t, linux.AT_FDCWD, fspath.Parse(pathname), disallowEmptyPath, followFinalSymlink, 0)
	if err != nil {
		return 0, err
	}
	defer pathOp.Release(t)
	ref, err := sys.LookupBPFObject(t, t.Kernel().VFS(), t.Credentials(), &pathOp.pop, ats)
	if err != nil {
		return 0, err
	}
	o, ok := ref.(*bpfObject)
	if !ok {
		ref.DecRef(t)
		return 0, linuxerr.EINVAL
	}
	if o.kind == bpfKindProg {
		mode = uint32(linux.O_RDWR)
	}
	// newBPFFD takes the reference of the lookup, and it drops that reference on error.
	file, err := newBPFFD(t, o, mode)
	if err != nil {
		return 0, err
	}
	return bpfInstallFD(t, file)
}
