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

package sys

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// A pinned BPF object is a regular file of bpffs. The file holds one reference to
// the object. The file system does not know the object type, so package sys does not
// import the system call package. The caller supplies the reference through the
// BPFObjectRef interface.

// BPFObjectRef is a reference to a BPF object. A pinned file holds one reference.
// The file drops it when the file is destroyed.
type BPFObjectRef interface {
	// IncRef adds one reference to the object.
	IncRef()

	// DecRef drops one reference to the object. The last reference frees the
	// object, and it takes the table lock. The kernfs lock fs.mu may be held when
	// the last DecRef of a node runs. So the lock order is fs.mu, then the table
	// lock, then a map lock. No table or map lock encloses a kernfs call.
	DecRef(ctx context.Context)

	// Kind names the kind of the object, such as "map" or "prog".
	Kind() string
}

// bpfPinKey is the context key of a pin. PinBPFObject sets it, and bpfDir.NewNode
// reads it.
type bpfPinKey struct{}

// bpfPin is the value of bpfPinKey. It holds the reference for the new node and the
// credentials of the owner of the node.
type bpfPin struct {
	ref   BPFObjectRef
	creds *auth.Credentials
}

// withPin returns a context that carries pin to the node creation of a MknodAt call.
func withPin(ctx context.Context, pin bpfPin) context.Context {
	return context.WithValue(ctx, bpfPinKey{}, pin)
}

// BPFPinFile describes the file that PinBPFObject creates.
type BPFPinFile struct {
	// Dir is the bpffs directory of the file.
	Dir *vfs.PathOperation

	// Name is the name of the file in Dir.
	Name string

	// Mode holds the permission bits of the file.
	Mode linux.FileMode
}

// PinBPFObject creates the regular file that file describes. The file pins ref.
//
// On success the file takes the reference, so the caller must not drop it. On error
// the caller keeps the reference. PinBPFObject returns EPERM when the directory is not
// on bpffs and when the name holds a dot. It returns EEXIST for an existing name, and
// EACCES when creds may not write the directory.
func PinBPFObject(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, file BPFPinFile, ref BPFObjectRef) error {
	vd, err := vfsObj.GetDentryAt(ctx, creds, file.Dir, &vfs.GetDentryOptions{CheckSearchable: true})
	if err != nil {
		return err
	}
	defer vd.DecRef(ctx)
	if _, ok := vd.Mount().Filesystem().Impl().(*bpfFilesystem); !ok {
		return linuxerr.EPERM
	}
	pop := &vfs.PathOperation{Root: vd, Start: vd, Path: fspath.Parse(file.Name)}
	return vfsObj.MknodAt(withPin(ctx, bpfPin{ref: ref, creds: creds}), creds, pop, &vfs.MknodOptions{Mode: linux.S_IFREG | file.Mode})
}

// LookupBPFObject returns a new reference to the object of the bpffs file at pop. The
// caller drops the reference with DecRef.
//
// It returns ENOENT for a missing path. It returns EACCES for a file that is not on
// bpffs, and for a file where creds lack the access types ats. It returns EINVAL for
// a directory of bpffs.
func LookupBPFObject(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, pop *vfs.PathOperation, ats vfs.AccessTypes) (BPFObjectRef, error) {
	vd, err := vfsObj.GetDentryAt(ctx, creds, pop, &vfs.GetDentryOptions{})
	if err != nil {
		return nil, err
	}
	defer vd.DecRef(ctx)
	if _, ok := vd.Mount().Filesystem().Impl().(*bpfFilesystem); !ok {
		return nil, linuxerr.EACCES
	}
	kd, ok := vd.Dentry().Impl().(*kernfs.Dentry)
	if !ok {
		return nil, linuxerr.EINVAL
	}
	node, ok := kd.Inode().(*bpfObjectNode)
	if !ok {
		return nil, linuxerr.EINVAL
	}
	if err := node.CheckPermissions(ctx, creds, ats); err != nil {
		return nil, err
	}
	// The dentry of vd keeps the node alive, so the node still holds its reference.
	node.ref.IncRef()
	return node.ref, nil
}

// bpfObjectNode is a regular file of bpffs that pins one BPF object.
//
// The node counts its dentries and links. The last reference of the node drops the
// reference to the object.
//
// +stateify savable
type bpfObjectNode struct {
	kernfs.InodeNotDirectory
	kernfs.InodeNotSymlink
	kernfs.InodeAlwaysValid
	kernfs.InodeAttrs
	kernfs.InodeNotAnonymous
	kernfs.InodeFSOwned
	kernfs.InodeWatches

	// refs counts the dentries and links of the node. It starts at one.
	refs atomicbitops.Int64

	// ref is the pinned object. The node drops it when refs reaches zero. It is
	// not saved, because the Android sandboxes refuse a checkpoint.
	ref BPFObjectRef `state:"nosave"`
}

var _ kernfs.Inode = (*bpfObjectNode)(nil)

// newBPFObjectNode returns a node with the permission bits of mode, owned by the
// credentials of pin. The node takes the reference of pin.
func (fs *bpfFilesystem) newBPFObjectNode(ctx context.Context, pin bpfPin, mode linux.FileMode) *bpfObjectNode {
	n := &bpfObjectNode{ref: pin.ref}
	n.InodeAttrs.Init(ctx, pin.creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeRegular|mode)
	n.refs.Store(1)
	return n
}

// IncRef implements kernfs.Inode.IncRef.
func (n *bpfObjectNode) IncRef() {
	if n.refs.Add(1) == 1 {
		panic("bpfObjectNode.IncRef called on a node with no references")
	}
}

// TryIncRef implements kernfs.Inode.TryIncRef. It fails once the node has no
// references.
func (n *bpfObjectNode) TryIncRef() bool {
	for {
		v := n.refs.Load()
		if v <= 0 {
			return false
		}
		if n.refs.CompareAndSwap(v, v+1) {
			return true
		}
	}
}

// DecRef implements kernfs.Inode.DecRef. The last reference drops the reference to
// the object. A count below zero panics, as kernfs.Dentry.DecRef does.
func (n *bpfObjectNode) DecRef(ctx context.Context) {
	v := n.refs.Add(-1)
	if v == 0 {
		n.ref.DecRef(ctx)
	} else if v < 0 {
		panic("bpfObjectNode.DecRef called without holding a reference")
	}
}

// Keep implements kernfs.Inode.Keep. The dentry of a pin stays in the tree until
// unlink, so the dentry cache does not evict it.
func (*bpfObjectNode) Keep() bool {
	return true
}

// StatFS implements kernfs.Inode.StatFS.
func (*bpfObjectNode) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(bpfFSMagic), nil
}

// Open implements kernfs.Inode.Open. Open of a pinned object gives EIO. Use
// BPF_OBJ_GET to get a descriptor of the object.
func (*bpfObjectNode) Open(context.Context, *vfs.ResolvingPath, *kernfs.Dentry, vfs.OpenOptions) (*vfs.FileDescription, error) {
	return nil, linuxerr.EIO
}
