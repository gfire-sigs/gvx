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

package vfs

import (
	"fmt"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

// landlockLayerAccess is the filesystem access that one layer of a
// LandlockDomain grants on a LandlockObject.
//
// +stateify savable
type landlockLayerAccess struct {
	// layer is the index of the layer in the domain.
	layer uint8

	// accessFS is the set of filesystem rights that the layer grants.
	accessFS uint64
}

// LandlockDomain is an immutable stack of 1 to 16 Landlock layers enforced on
// a task. Each layer is a snapshot of one ruleset. A request is allowed if
// every layer grants each requested right that it handles, through rules on
// the file or on any directory that the ancestor walk visits.
//
// +stateify savable
type LandlockDomain struct {
	// refs is the number of references on the domain. Each task whose
	// credentials carry the domain holds one reference. When refs reaches
	// zero, the domain drops its references on its objects; refs never
	// increases again after that.
	refs atomicbitops.Int64

	// parent is the domain that this domain was stacked onto, or nil. Only
	// parent's identity is used, for ptrace scoping (CanPtrace); parent may
	// have been released, and holds no references on its objects then.
	// parent is immutable.
	parent *LandlockDomain

	// handledAccessFS[i] is the set of filesystem rights that layer i
	// handles. len(handledAccessFS) is the number of layers. handledAccessFS
	// is immutable.
	handledAccessFS []uint64

	// rules maps each object that any layer has a filesystem rule on to the
	// access that those layers grant on it, in increasing layer order. The domain holds
	// one reference on each object in rules. rules and its slices are
	// immutable; stacking copies a slice before it appends to it.
	rules map[*LandlockObject][]landlockLayerAccess
}

var _ auth.LandlockDomain = (*LandlockDomain)(nil)

// LandlockDomainOf returns the Landlock domain carried in creds, or nil if
// creds carries none.
func LandlockDomainOf(creds *auth.Credentials) *LandlockDomain {
	if creds == nil {
		return nil
	}
	dom, _ := creds.LandlockDomain.(*LandlockDomain)
	return dom
}

// StackLandlockDomain creates a new LandlockDomain by stacking a snapshot of
// ruleset onto parent (which may be nil). Returns E2BIG if parent already has
// 16 layers.
func StackLandlockDomain(parent *LandlockDomain, ruleset *LandlockRuleset) (*LandlockDomain, error) {
	var parentHandled []uint64
	var parentRules map[*LandlockObject][]landlockLayerAccess
	if parent != nil {
		if len(parent.handledAccessFS) >= linux.LANDLOCK_MAX_NUM_LAYERS {
			return nil, linuxerr.E2BIG
		}
		parentHandled = parent.handledAccessFS
		parentRules = parent.rules
	}

	ruleset.mu.Lock()
	defer ruleset.mu.Unlock()

	layer := uint8(len(parentHandled))
	handled := append(parentHandled[:len(parentHandled):len(parentHandled)], ruleset.handledAccessFS)

	rules := make(map[*LandlockObject][]landlockLayerAccess, len(parentRules)+len(ruleset.rules))
	for obj, grants := range parentRules {
		obj.IncRef()
		rules[obj] = grants
	}
	for obj, access := range ruleset.rules {
		grants, ok := rules[obj]
		if !ok {
			obj.IncRef()
		}
		// The three-index slice makes append copy grants, so the parent's
		// slice is never modified.
		rules[obj] = append(grants[:len(grants):len(grants)], landlockLayerAccess{
			layer:    layer,
			accessFS: access,
		})
	}

	return &LandlockDomain{
		refs:            atomicbitops.FromInt64(1),
		parent:          parent,
		handledAccessFS: handled,
		rules:           rules,
	}, nil
}

// NumLayers returns the number of stacked layers in d (1..16).
func (d *LandlockDomain) NumLayers() int {
	return len(d.handledAccessFS)
}

// HandledAccessFS returns the union of filesystem rights handled by any layer
// in d.
func (d *LandlockDomain) HandledAccessFS() uint64 {
	var access uint64
	for _, h := range d.handledAccessFS {
		access |= h
	}
	return access
}

// IncRef increments d's reference count. The caller must already hold a
// reference on d. IncRef does nothing if d is nil.
func (d *LandlockDomain) IncRef() {
	if d == nil {
		return
	}
	if d.refs.Add(1) <= 1 {
		panic("vfs.LandlockDomain.IncRef called without holding a reference")
	}
}

// DecRef decrements d's reference count. When it drops the last reference, d
// drops its references on its objects. DecRef does nothing if d is nil.
func (d *LandlockDomain) DecRef(ctx context.Context) {
	if d == nil {
		return
	}
	r := d.refs.Add(-1)
	if r < 0 {
		panic("vfs.LandlockDomain.DecRef called without holding a reference")
	}
	if r != 0 {
		return
	}
	for obj := range d.rules {
		obj.DecRef(ctx)
	}
}

// CheckMountChange returns EPERM if d does not allow its task to change the
// mount tree, as by mount(2), umount2(2), pivot_root(2), move_mount(2) or a
// remount through fsconfig(2), and nil otherwise. Any domain refuses mount
// changes, whatever rights it handles, so that a task cannot escape its rules
// by remounting; a nil d allows them.
func (d *LandlockDomain) CheckMountChange() error {
	if d != nil {
		return linuxerr.EPERM
	}
	return nil
}

// CheckLandlockMountChangeAt returns nil if creds has no Landlock domain.
// Otherwise it resolves the paths in pops, in order, and returns the error of
// the first that fails to resolve, or EPERM, as LandlockDomain.CheckMountChange
// does, if all of them resolve. It resolves the paths only so that their
// errors come before the EPERM, and does not act on the resolved files. For
// example, a bind mount onto a missing target by a task with a domain fails
// with ENOENT, and a bind mount onto an existing target fails with EPERM.
func (vfs *VirtualFilesystem) CheckLandlockMountChangeAt(ctx context.Context, creds *auth.Credentials, pops ...*PathOperation) error {
	dom := LandlockDomainOf(creds)
	if dom == nil {
		return nil
	}
	for _, pop := range pops {
		vd, err := vfs.GetDentryAt(ctx, creds, pop, &GetDentryOptions{})
		if err != nil {
			return err
		}
		vd.DecRef(ctx)
	}
	return dom.CheckMountChange()
}

// CanPtrace implements auth.LandlockDomain.CanPtrace.
func (d *LandlockDomain) CanPtrace(tracee auth.LandlockDomain) bool {
	if d == nil {
		return true
	}
	o, _ := tracee.(*LandlockDomain)
	for cur := o; cur != nil; cur = cur.parent {
		if cur == d {
			return true
		}
	}
	return false
}

// landlockCheckState tracks, during an ancestor walk, the requested
// filesystem rights that each layer of a domain has not granted yet.
type landlockCheckState struct {
	dom *LandlockDomain

	// unmet[i] is the set of requested rights that layer i handles and has
	// not granted yet.
	unmet [linux.LANDLOCK_MAX_NUM_LAYERS]uint64

	// pending has bit i set if unmet[i] != 0.
	pending uint32
}

// init initializes s for evaluating the filesystem rights in reqAccessFS under
// dom. Returns true if the check is already satisfied without needing to walk
// any objects.
func (s *landlockCheckState) init(dom *LandlockDomain, reqAccessFS uint64) bool {
	s.dom = dom
	for i, h := range dom.handledAccessFS {
		if u := reqAccessFS & h; u != 0 {
			s.unmet[i] = u
			s.pending |= 1 << i
		}
	}
	return s.pending == 0
}

// visitObject applies the grants on obj from s.dom. Returns false once every
// layer has granted every requested right that it handles (signaling the walk
// to stop early), or true if walking must continue.
func (s *landlockCheckState) visitObject(obj *LandlockObject) bool {
	if obj == nil {
		return true
	}
	for _, g := range s.dom.rules[obj] {
		bit := uint32(1) << g.layer
		if s.pending&bit == 0 {
			continue
		}
		if s.unmet[g.layer] &^= g.accessFS; s.unmet[g.layer] == 0 {
			s.pending &^= bit
		}
	}
	return s.pending != 0
}

// CheckAccessFS returns nil if d allows the filesystem rights in reqAccessFS
// on the file at vd, and EACCES otherwise. Each layer of d must grant every
// requested right that it handles, through rules on the file or on a
// directory that the ancestor walk from vd visits; the walk ends at the root
// of the mount namespace. A nil d allows all access, and files reached through
// internal mounts are always allowed.
//
// The walk takes references on the mounts and mount points that it crosses.
// CheckAccessFS hands them to deferred, and the caller must call
// deferred.Release after it releases its filesystem locks. If deferred is nil,
// CheckAccessFS drops them before it returns; the caller must then hold no
// filesystem locks.
//
// Preconditions: The caller holds a reference on vd, if vd.Ok().
func (d *LandlockDomain) CheckAccessFS(ctx context.Context, vd VirtualDentry, reqAccessFS uint64, deferred *DeferredDecRefs) error {
	if d == nil {
		return nil
	}
	if !vd.Ok() {
		return linuxerr.EACCES
	}
	if vd.mount.IsInternal() {
		return nil
	}
	var state landlockCheckState
	if state.init(d, reqAccessFS) {
		return nil
	}
	if deferred == nil {
		var local DeferredDecRefs
		defer local.Release(ctx)
		deferred = &local
	}
	return walkLandlockMounts(ctx, &state, vd.mount, vd.dentry, deferred)
}

// CheckParentlessFileAccessFS is like CheckAccessFS for a file whose dentry
// has no parent although the file belongs to directory dir, such as a message
// queue opened by name through mq_open(2), whose dentry is not linked into
// its mqueue filesystem's tree. Rules on the file itself apply, and then the
// ancestor walk runs from dir.
//
// Preconditions: file is a dentry of dir.Mount()'s filesystem. The caller
// holds references on file and on dir, if dir.Ok().
func (d *LandlockDomain) CheckParentlessFileAccessFS(ctx context.Context, file *Dentry, dir VirtualDentry, reqAccessFS uint64, deferred *DeferredDecRefs) error {
	if d == nil {
		return nil
	}
	if file == nil || !dir.Ok() {
		return linuxerr.EACCES
	}
	if dir.mount.IsInternal() {
		return nil
	}
	var state landlockCheckState
	if state.init(d, reqAccessFS) {
		return nil
	}
	if !state.visitObject(file.LookupLandlockObject()) {
		return nil
	}
	if deferred == nil {
		var local DeferredDecRefs
		defer local.Release(ctx)
		deferred = &local
	}
	return walkLandlockMounts(ctx, &state, dir.mount, dir.dentry, deferred)
}

// CheckLandlock checks the filesystem rights in reqAccessFS on file d, reached
// through rp.Mount(), against the Landlock domain of rp's credentials, as
// LandlockDomain.CheckAccessFS does. rp owns the references that the ancestor
// walk takes, and drops them in rp.Release, so FilesystemImpl methods may call
// CheckLandlock with filesystem locks held.
//
// If rp's credentials have a Landlock domain, CheckLandlock also records in rp
// that the FilesystemImpl made a Landlock check, whatever its result. VFS
// refuses an open that succeeds without such a check (see
// VirtualFilesystem.OpenAt), and warns about a checked mutation, such as
// mkdir, that succeeds without one (see warnIfLandlockUnchecked).
//
// Preconditions: d is a dentry of rp.Mount()'s filesystem. The caller holds a
// reference on d.
func (rp *ResolvingPath) CheckLandlock(ctx context.Context, d *Dentry, reqAccessFS uint64) error {
	dom := LandlockDomainOf(rp.creds)
	if dom == nil {
		return nil
	}
	return rp.checkLandlock(ctx, dom, d, reqAccessFS)
}

// CheckLandlockCreate checks the creation of a file of ftype's type in
// directory parent against the Landlock domain of rp's credentials, as
// ResolvingPath.CheckLandlock does. The creation needs the right for the new
// file's type on parent: for example, LANDLOCK_ACCESS_FS_MAKE_DIR for a
// directory. It returns EACCES if the domain denies the creation.
//
// The check must pass before the file is created, while the name is known to
// be free, so that a denied creation creates nothing.
//
// Preconditions: parent is a dentry of rp.Mount()'s filesystem. The caller
// holds a reference on parent.
func (rp *ResolvingPath) CheckLandlockCreate(ctx context.Context, parent *Dentry, ftype linux.FileMode) error {
	dom := LandlockDomainOf(rp.creds)
	if dom == nil {
		return nil
	}
	return rp.checkLandlock(ctx, dom, parent, landlockAccessFSForCreate(ftype))
}

// CheckLandlockLink checks the creation, in directory newParent, of a hard link
// to an existing file of ftype's type against the Landlock domain of rp's
// credentials, and returns EACCES if the domain denies it. ftype is the file's
// type as LandlockFileType returns it, so that linking a whiteout is checked
// as linking a regular file. The link needs the right to create a file of
// ftype's type on newParent, as ResolvingPath.CheckLandlockCreate checks.
// sameDir is true if the existing file is in newParent; the root of a
// filesystem is in no directory.
//
// Landlock ABI v1 has no right that allows a file to gain a parent directory,
// so a link into another directory fails with EXDEV for every caller with a
// domain, once newParent grants the right; EACCES takes priority, so that the
// caller falls back to copying the file only if the copy could succeed. For
// example, linking a regular file within one directory needs
// LANDLOCK_ACCESS_FS_MAKE_REG on it, while linking it into another directory
// fails with EACCES without MAKE_REG there, and with EXDEV otherwise.
//
// Preconditions: newParent is a dentry of rp.Mount()'s filesystem. The caller
// holds a reference on newParent.
func (rp *ResolvingPath) CheckLandlockLink(ctx context.Context, newParent *Dentry, ftype linux.FileMode, sameDir bool) error {
	dom := LandlockDomainOf(rp.creds)
	if dom == nil {
		return nil
	}
	if err := rp.checkLandlock(ctx, dom, newParent, landlockAccessFSForCreate(ftype)); err != nil {
		return err
	}
	if !sameDir {
		return linuxerr.EXDEV
	}
	return nil
}

// CheckLandlockRename checks the rename of a file of renamedType's type from
// directory oldParent to directory newParent against the Landlock domain of
// rp's credentials, and returns EACCES if the domain denies it. replacedType
// is the type of the file at the new name, which the rename replaces, or
// exchanges with if flags contains RENAME_EXCHANGE; it is 0 if the new name is
// free. Both types are as LandlockFileType returns them, so that a whiteout is
// checked as a regular file.
//
// Without RENAME_EXCHANGE, oldParent needs the right to remove the renamed
// file, and newParent needs the right to create it and, if a file is replaced,
// the right to remove that file. With RENAME_EXCHANGE, each parent needs the
// rights to remove the file that leaves it and to create the file that enters
// it. With RENAME_WHITEOUT, oldParent also needs LANDLOCK_ACCESS_FS_MAKE_REG
// for the whiteout that the rename leaves at the old name (see
// LandlockFileType). If oldParent is newParent, the union of these rights is
// checked on it.
//
// As for CheckLandlockLink, Landlock ABI v1 has no right that allows a file to
// change its parent directory: if oldParent is not newParent, the rename fails
// with EXDEV for every caller with a domain, once both parents grant their
// rights. For example, renaming a regular file within one directory needs
// LANDLOCK_ACCESS_FS_REMOVE_FILE and LANDLOCK_ACCESS_FS_MAKE_REG on it, while
// moving it into another directory fails with EACCES if either right is
// denied, and with EXDEV otherwise.
//
// Preconditions: oldParent and newParent are dentries of rp.Mount()'s
// filesystem. The caller holds references on them. flags does not contain
// RENAME_EXCHANGE if replacedType is 0.
func (rp *ResolvingPath) CheckLandlockRename(ctx context.Context, oldParent, newParent *Dentry, renamedType, replacedType linux.FileMode, flags uint32) error {
	dom := LandlockDomainOf(rp.creds)
	if dom == nil {
		return nil
	}
	oldAccessFS := landlockAccessFSForRemove(renamedType)
	newAccessFS := landlockAccessFSForCreate(renamedType)
	if replacedType != 0 {
		newAccessFS |= landlockAccessFSForRemove(replacedType)
		if flags&linux.RENAME_EXCHANGE != 0 {
			oldAccessFS |= landlockAccessFSForCreate(replacedType)
		}
	}
	if flags&linux.RENAME_WHITEOUT != 0 {
		oldAccessFS |= linux.LANDLOCK_ACCESS_FS_MAKE_REG
	}
	if oldParent == newParent {
		return rp.checkLandlock(ctx, dom, oldParent, oldAccessFS|newAccessFS)
	}
	if err := rp.checkLandlock(ctx, dom, oldParent, oldAccessFS); err != nil {
		return err
	}
	if err := rp.checkLandlock(ctx, dom, newParent, newAccessFS); err != nil {
		return err
	}
	return linuxerr.EXDEV
}

// CheckLandlockMknod makes the checks of mknod(2) with opts in directory
// parent that a caller with a Landlock domain gets from the filesystem, in
// this order, and returns the error of the first that fails:
//
//  1. The Landlock check of CheckLandlockCreate for the type of the new file,
//     which fails with EACCES. For example, a socket file needs
//     LANDLOCK_ACCESS_FS_MAKE_SOCK, and a whiteout needs
//     LANDLOCK_ACCESS_FS_MAKE_REG (see LandlockFileType).
//  2. The capability check of CheckMknodCapability, which fails with EPERM.
//
// A caller without a Landlock domain gets the capability check before path
// resolution instead, and CheckLandlockMknod makes no check for it. So a
// caller with a domain that may not create a device node gets EACCES if its
// domain or the permissions of parent deny it, and EPERM only otherwise.
//
// Preconditions: parent is a dentry of rp.Mount()'s filesystem. The caller
// holds a reference on parent.
func (rp *ResolvingPath) CheckLandlockMknod(ctx context.Context, parent *Dentry, opts *MknodOptions) error {
	dom := LandlockDomainOf(rp.creds)
	if dom == nil {
		return nil
	}
	if err := rp.checkLandlock(ctx, dom, parent, landlockAccessFSForCreate(LandlockFileType(opts.Mode, opts.DevMajor, opts.DevMinor))); err != nil {
		return err
	}
	return CheckMknodCapability(rp.creds, opts)
}

// warnIfLandlockUnchecked logs a warning, or panics if invariant checking is
// enabled, if rp's credentials have a Landlock domain and the FilesystemImpl
// made no Landlock check while it performed the mutation op through rp.
func (rp *ResolvingPath) warnIfLandlockUnchecked(ctx context.Context, op string) {
	if rp.flags&rpflagsLandlockChecked != 0 || LandlockDomainOf(rp.creds) == nil {
		return
	}
	rp.warnLandlock(ctx, fmt.Sprintf("%T.%s succeeded without checking the caller's Landlock domain", rp.mount.fs.impl, op))
}

// warnLandlock logs msg as a warning, or panics with msg if invariant checking
// is enabled.
func (rp *ResolvingPath) warnLandlock(ctx context.Context, msg string) {
	if checkInvariants {
		panic(msg)
	}
	ctx.Warningf("%s", msg)
}

// checkLandlock is CheckLandlock for rp's Landlock domain dom.
//
// Preconditions: dom == LandlockDomainOf(rp.Credentials()) != nil. d is a
// dentry of rp.Mount()'s filesystem. The caller holds a reference on d.
func (rp *ResolvingPath) checkLandlock(ctx context.Context, dom *LandlockDomain, d *Dentry, reqAccessFS uint64) error {
	rp.flags |= rpflagsLandlockChecked
	return dom.CheckAccessFS(ctx, VirtualDentry{mount: rp.mount, dentry: d}, reqAccessFS, &rp.deferred)
}

// walkLandlockMounts runs the ancestor walk from d reached through mnt and
// applies the LandlockObject of each visited file to state. It returns nil
// once state is satisfied, or EACCES if the walk ends first. References that
// the walk takes on mounts and mount points go to deferred.
//
// The walk visits d and its ancestors up to mnt's root. At mnt's root, it
// continues at mnt's mount point in the parent mount, but skips the covered
// directory itself. It ends at the root of the mount namespace, or after the
// root of a mount that has no parent.
//
// Preconditions: deferred != nil. The caller holds references on mnt and d.
func walkLandlockMounts(ctx context.Context, state *landlockCheckState, mnt *Mount, d *Dentry, deferred *DeferredDecRefs) error {
	skipStart := false
	for {
		root := mnt.root
		satisfied := false
		reachedRoot := false
		mnt.fs.impl.WalkAncestors(d, func(cur *Dentry) bool {
			if skipStart {
				// cur is the directory covered by the previous mount.
				skipStart = false
				return true
			}
			if !state.visitObject(cur.LookupLandlockObject()) {
				satisfied = true
				return false
			}
			if cur == root {
				reachedRoot = true
				return false
			}
			return true
		})
		if satisfied {
			return nil
		}
		if !reachedRoot && root != nil {
			// The walk reached the top of the filesystem without passing
			// mnt's root, so d is outside the subtree that mnt exposes: d was
			// moved out of a bind mount's subtree after it was reached through
			// the bind mount. d is still reached through mnt, so visit mnt's
			// root as if d were beneath it, then continue at mnt's mount point.
			if !state.visitObject(root.LookupLandlockObject()) {
				return nil
			}
		}

		// getMountpointAt skips mounts stacked directly on the root of their
		// parent mount. An empty vfsroot makes it climb past the task's root
		// directory.
		next := mnt.vfs.getMountpointAt(ctx, mnt, VirtualDentry{}, deferred)
		if !next.Ok() {
			return linuxerr.EACCES
		}
		deferred.add(next.mount)
		deferred.add(next.dentry)
		if next.dentry == next.mount.root {
			// The covered directory is the root of a mount that has no
			// parent, so it has no parent to visit.
			return linuxerr.EACCES
		}
		mnt = next.mount
		d = next.dentry
		skipStart = true
	}
}
