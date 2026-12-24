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
	"z.gfire.dev/gvx/pkg/sync"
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

	// handledAccessFSUnion is the union of handledAccessFS. It is immutable.
	handledAccessFSUnion uint64 `state:"nosave"`

	// everyLayerHandlesRefer is true if every layer handles
	// LANDLOCK_ACCESS_FS_REFER. It is immutable.
	everyLayerHandlesRefer bool `state:"nosave"`

	// rules maps each object that any layer has a filesystem rule on to the
	// access that those layers grant on it, in increasing layer order. The domain holds
	// one reference on each object in rules. rules and its slices are
	// immutable; stacking copies a slice before it appends to it.
	rules map[*LandlockObject][]landlockLayerAccess
}

var _ auth.LandlockDomain = (*LandlockDomain)(nil)

// LandlockDomainOf returns the Landlock domain carried in creds, or nil if
// creds carries none.
//
// +checkescape:hard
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

	d := &LandlockDomain{
		refs:            atomicbitops.FromInt64(1),
		parent:          parent,
		handledAccessFS: handled,
		rules:           rules,
	}
	d.initDerived()
	return d, nil
}

// initDerived computes handledAccessFSUnion and everyLayerHandlesRefer from
// handledAccessFS.
func (d *LandlockDomain) initDerived() {
	var union uint64
	everyRefer := true
	for _, h := range d.handledAccessFS {
		union |= h
		if h&linux.LANDLOCK_ACCESS_FS_REFER == 0 {
			everyRefer = false
		}
	}
	d.handledAccessFSUnion = union
	d.everyLayerHandlesRefer = everyRefer
}

// NumLayers returns the number of stacked layers in d (1..16).
//
// +checkescape:hard
func (d *LandlockDomain) NumLayers() int {
	return len(d.handledAccessFS)
}

// HandledAccessFS returns the union of filesystem rights handled by any layer
// in d.
//
// +checkescape:hard
func (d *LandlockDomain) HandledAccessFS() uint64 {
	return d.handledAccessFSUnion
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
//
// +checkescape:hard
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

// landlockVisitor receives each LandlockObject encountered during a mount
// ancestor walk. Returning false stops the walk early.
type landlockVisitor interface {
	visitObject(obj *LandlockObject) bool
}

// landlockMountWalk holds the state of an ancestor walk across mounts, and its
// FilesystemImpl.WalkAncestors callback, which is bound once so that the walk
// does not allocate a closure.
type landlockMountWalk struct {
	visitor     landlockVisitor
	visitFn     func(*Dentry) bool
	root        *Dentry
	skipStart   bool
	satisfied   bool
	reachedRoot bool
}

// init makes v the visitor of w and visitFn the FilesystemImpl.WalkAncestors
// callback of w. visitFn must pass the LandlockObject of each visited file to
// v, but it can skip a nil object if v ignores nil objects.
func (w *landlockMountWalk) init(v landlockVisitor, visitFn func(*Dentry) bool) {
	w.visitor = v
	w.visitFn = visitFn
}

// landlockCheckState tracks, during an ancestor walk, the requested
// filesystem rights that each layer of a domain has not granted yet.
type landlockCheckState struct {
	walk landlockMountWalk
	dom  *LandlockDomain

	// unmet[i] is the set of requested rights that layer i handles and has
	// not granted yet.
	unmet [linux.LANDLOCK_MAX_NUM_LAYERS]uint64

	// pending has bit i set if unmet[i] != 0.
	pending uint32
}

var landlockCheckStatePool = sync.Pool{
	New: func() any {
		s := &landlockCheckState{}
		s.walk.init(s, s.visitDentry)
		return s
	},
}

// init initializes s for evaluating the filesystem rights in reqAccessFS under
// dom.
//
// Preconditions: reqAccessFS&dom.handledAccessFSUnion != 0, so that some layer
// of dom has requested rights that it has not granted yet.
//
// +checkescape:hard
func (s *landlockCheckState) init(dom *LandlockDomain, reqAccessFS uint64) {
	s.dom = dom
	s.pending = 0
	for i, h := range dom.handledAccessFS {
		u := reqAccessFS & h
		s.unmet[i] = u
		if u != 0 {
			s.pending |= 1 << i
		}
	}
}

// visitDentry is the FilesystemImpl.WalkAncestors callback of s.walk.
func (s *landlockCheckState) visitDentry(cur *Dentry) bool {
	w := &s.walk
	if w.skipStart {
		// cur is the directory covered by the previous mount.
		w.skipStart = false
		return true
	}
	if obj := cur.LookupLandlockObject(); obj != nil && !s.visitObject(obj) {
		w.satisfied = true
		return false
	}
	if cur == w.root {
		w.reachedRoot = true
		return false
	}
	return true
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

// unmetAccessFS returns the requested rights that some layer handles and has
// not granted yet.
//
// +checkescape:hard
func (s *landlockCheckState) unmetAccessFS() uint64 {
	var unmet uint64
	for i := range s.dom.handledAccessFS {
		unmet |= s.unmet[i]
	}
	return unmet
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
	if d.deniedAccessFS(ctx, vd, reqAccessFS, deferred) != 0 {
		return linuxerr.EACCES
	}
	return nil
}

// deniedAccessFS returns the rights in reqAccessFS that d denies on the file
// at vd: those that some layer of d handles but does not grant, through the
// rules that CheckAccessFS applies. It returns 0 if d allows them all. It
// treats deferred as CheckAccessFS does.
//
// Preconditions: d != nil. vd.Ok(). The caller holds a reference on vd.
func (d *LandlockDomain) deniedAccessFS(ctx context.Context, vd VirtualDentry, reqAccessFS uint64, deferred *DeferredDecRefs) uint64 {
	if vd.mount.IsInternal() || reqAccessFS&d.handledAccessFSUnion == 0 {
		return 0
	}
	if len(d.rules) == 0 {
		return reqAccessFS & d.handledAccessFSUnion
	}
	if deferred == nil {
		var local DeferredDecRefs
		denied := d.deniedAccessFSDeferred(ctx, vd, reqAccessFS, &local)
		local.Release(ctx)
		return denied
	}
	return d.deniedAccessFSDeferred(ctx, vd, reqAccessFS, deferred)
}

// deniedAccessFSDeferred is deniedAccessFS for a non-nil deferred, after the
// checks that need no ancestor walk.
func (d *LandlockDomain) deniedAccessFSDeferred(ctx context.Context, vd VirtualDentry, reqAccessFS uint64, deferred *DeferredDecRefs) uint64 {
	state := landlockCheckStatePool.Get().(*landlockCheckState)
	var denied uint64
	state.init(d, reqAccessFS)
	if !walkLandlockMounts(ctx, &state.walk, vd.mount, vd.dentry, deferred) {
		denied = state.unmetAccessFS()
	}
	state.dom = nil
	state.walk.root = nil
	landlockCheckStatePool.Put(state)
	return denied
}

// parentlessDeniedAccessFS returns the rights in reqAccessFS that d denies on
// file, as deniedAccessFS does for a file whose dentry has no parent although
// the file belongs to directory dir, such as a message queue opened by name
// through mq_open(2), whose dentry is not linked into its mqueue filesystem's
// tree. Rules on the file itself apply, and then the ancestor walk runs from
// dir. It returns 0 if d allows them all. It treats deferred as CheckAccessFS
// does.
//
// Preconditions: d != nil. file != nil. dir.Ok(). file is a dentry of
// dir.Mount()'s filesystem. The caller holds references on file and on dir.
func (d *LandlockDomain) parentlessDeniedAccessFS(ctx context.Context, file *Dentry, dir VirtualDentry, reqAccessFS uint64, deferred *DeferredDecRefs) uint64 {
	if dir.mount.IsInternal() || reqAccessFS&d.handledAccessFSUnion == 0 {
		return 0
	}
	if len(d.rules) == 0 {
		return reqAccessFS & d.handledAccessFSUnion
	}
	if deferred == nil {
		var local DeferredDecRefs
		denied := d.parentlessDeniedAccessFSDeferred(ctx, file, dir, reqAccessFS, &local)
		local.Release(ctx)
		return denied
	}
	return d.parentlessDeniedAccessFSDeferred(ctx, file, dir, reqAccessFS, deferred)
}

// parentlessDeniedAccessFSDeferred is parentlessDeniedAccessFS for a non-nil
// deferred, after the checks that need no ancestor walk.
func (d *LandlockDomain) parentlessDeniedAccessFSDeferred(ctx context.Context, file *Dentry, dir VirtualDentry, reqAccessFS uint64, deferred *DeferredDecRefs) uint64 {
	state := landlockCheckStatePool.Get().(*landlockCheckState)
	var denied uint64
	state.init(d, reqAccessFS)
	if state.visitObject(file.LookupLandlockObject()) && !walkLandlockMounts(ctx, &state.walk, dir.mount, dir.dentry, deferred) {
		denied = state.unmetAccessFS()
	}
	state.dom = nil
	state.walk.root = nil
	landlockCheckStatePool.Put(state)
	return denied
}

// CheckLandlock checks the filesystem rights in reqAccessFS on file d, reached
// through rp.Mount(), against the Landlock domain of rp's credentials, as
// LandlockDomain.CheckAccessFS does. rp owns the references that the ancestor
// walk takes, and drops them in rp.Release, so FilesystemImpl methods may call
// CheckLandlock with filesystem locks held.
//
// If rp's credentials have a Landlock domain and the domain allows the access,
// CheckLandlock records in rp that the FilesystemImpl made a Landlock check.
// VFS refuses an open that succeeds without such a check (see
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
// to file, an existing file of ftype's type, against the Landlock domain of
// rp's credentials. The old parent of file is its parent in rp.Mount()'s
// filesystem, as FilesystemImpl.WalkAncestors finds it. The root of the
// filesystem is its own parent, as on Linux, so that linking it into itself
// is a link within one directory. ftype is the file's type as
// LandlockFileType returns it, so that linking a whiteout is checked as
// linking a regular file.
//
// The link needs the right to create a file of ftype's type on newParent, as
// ResolvingPath.CheckLandlockCreate checks, and fails with EACCES without it.
// If oldParent is not newParent, the link also gives file another parent
// directory, and fails with EXDEV unless the domain allows file to move from
// oldParent to newParent (see ResolvingPath.checkLandlockReparent). If file
// is the root of rp.Mount(), such as the root of a bind mount, it is its own
// old parent for these checks, so that rules on its parent outside the mount
// do not apply; its parent still decides whether the link is within one
// directory. EACCES takes priority, so that the caller falls back to copying
// the file only if the copy could succeed. For example, linking a regular file
// within one directory needs LANDLOCK_ACCESS_FS_MAKE_REG on it, while linking
// it into another directory fails with EACCES without MAKE_REG there, and with
// EXDEV if MAKE_REG is granted but LANDLOCK_ACCESS_FS_REFER is not.
//
// Preconditions: newParent and file are dentries of rp.Mount()'s filesystem.
// The caller holds references on them.
func (rp *ResolvingPath) CheckLandlockLink(ctx context.Context, newParent, file *Dentry, ftype linux.FileMode) error {
	if rp.creds == nil || rp.creds.LandlockDomain == nil {
		return nil
	}
	return rp.checkLandlockLink(ctx, newParent, file, ftype)
}

// checkLandlockLink is not inlined, so that CheckLandlockLink is inlined
// into its callers.
//
//go:noinline
func (rp *ResolvingPath) checkLandlockLink(ctx context.Context, newParent, file *Dentry, ftype linux.FileMode) error {
	dom := LandlockDomainOf(rp.creds)
	if dom == nil {
		return nil
	}
	if checkInvariants {
		if ftype.FileType() == 0 {
			panic(fmt.Sprintf("%T.LinkAt: zero file type", rp.mount.fs.impl))
		}
	}
	if rp.mount.IsInternal() {
		rp.flags |= rpflagsLandlockChecked
		return nil
	}
	makeAccessFS := landlockAccessFSForCreate(ftype)
	oldParent := rp.parentOf(file)
	if oldParent == nil {
		oldParent = file
	}
	if oldParent == newParent {
		return rp.checkLandlock(ctx, dom, newParent, makeAccessFS)
	}
	if file == rp.mount.root {
		oldParent = file
	}
	return rp.checkLandlockReparent(ctx, dom, oldParent, newParent, 0 /* oldAccessFS */, makeAccessFS, file, ftype, nil /* toOld */, 0 /* toOldType */)
}

// landlockParentVisitor finds the parent of target through
// FilesystemImpl.WalkAncestors, with visitFn bound once to visit so that the
// walk does not allocate a closure.
type landlockParentVisitor struct {
	target  *Dentry
	parent  *Dentry
	visitFn func(*Dentry) bool
}

var landlockParentVisitorPool = sync.Pool{
	New: func() any {
		v := &landlockParentVisitor{}
		v.visitFn = v.visit
		return v
	},
}

// visit is the FilesystemImpl.WalkAncestors callback of v. It skips v.target,
// stores the next visited dentry in v.parent, and stops the walk there.
func (v *landlockParentVisitor) visit(cur *Dentry) bool {
	if cur == v.target {
		return true
	}
	v.parent = cur
	return false
}

// parentOf returns the parent of d in rp.Mount()'s filesystem, as
// FilesystemImpl.WalkAncestors finds it, or nil if d has no parent.
//
// Preconditions: d is a dentry of rp.Mount()'s filesystem. The caller holds a
// reference on d.
func (rp *ResolvingPath) parentOf(d *Dentry) *Dentry {
	v := landlockParentVisitorPool.Get().(*landlockParentVisitor)
	v.target = d
	v.parent = nil
	rp.mount.fs.impl.WalkAncestors(d, v.visitFn)
	parent := v.parent
	v.target = nil
	v.parent = nil
	landlockParentVisitorPool.Put(v)
	return parent
}

// CheckLandlockRename checks the rename of renamed, a file of renamedType's
// type, from directory oldParent to directory newParent against the Landlock
// domain of rp's credentials. replaced is the file at the new name, which the
// rename replaces, or exchanges with if flags contains RENAME_EXCHANGE, and
// replacedType is its type; replaced is nil and replacedType is 0 if the new
// name is free. Both types are as LandlockFileType returns them, so that a
// whiteout is checked as a regular file.
//
// Without RENAME_EXCHANGE, oldParent needs the right to remove the renamed
// file, and newParent needs the right to create it and, if a file is replaced,
// the right to remove that file. With RENAME_EXCHANGE, each parent needs the
// rights to remove the file that leaves it and to create the file that enters
// it. With RENAME_WHITEOUT, oldParent also needs LANDLOCK_ACCESS_FS_MAKE_REG
// for the whiteout that the rename leaves at the old name (see
// LandlockFileType). If oldParent is newParent, the union of these rights is
// checked on it. The rename fails with EACCES if a parent does not grant its
// rights.
//
// If oldParent is not newParent, the rename also moves renamed, and with
// RENAME_EXCHANGE replaced, to another parent directory. Once both parents
// grant their rights, the rename fails with EXDEV unless the domain allows
// each moved file to move (see ResolvingPath.checkLandlockReparent). If
// renamed is the root of rp.Mount(), it is its own old parent for these
// checks, also for the rights to remove it, so that rules on oldParent, which
// is outside the mount, do not apply. For example, renaming a regular file
// within one directory needs LANDLOCK_ACCESS_FS_REMOVE_FILE and
// LANDLOCK_ACCESS_FS_MAKE_REG on it, while moving it into another directory
// fails with EACCES if either right is denied, and then with EXDEV if
// LANDLOCK_ACCESS_FS_REFER is denied.
//
// Preconditions: oldParent, newParent, renamed and replaced (if not nil) are
// dentries of rp.Mount()'s filesystem. The caller holds references on them.
// oldParent is the parent of renamed, and newParent the parent of replaced.
// flags does not contain RENAME_EXCHANGE if replaced is nil.
func (rp *ResolvingPath) CheckLandlockRename(ctx context.Context, oldParent, newParent, renamed, replaced *Dentry, renamedType, replacedType linux.FileMode, flags uint32) error {
	if rp.creds.LandlockDomain == nil {
		return nil
	}
	return rp.checkLandlockRename(ctx, oldParent, newParent, renamed, replaced, renamedType, replacedType, flags)
}

// checkLandlockRename is not inlined, so that CheckLandlockRename is inlined
// into its callers.
//
//go:noinline
func (rp *ResolvingPath) checkLandlockRename(ctx context.Context, oldParent, newParent, renamed, replaced *Dentry, renamedType, replacedType linux.FileMode, flags uint32) error {
	dom := LandlockDomainOf(rp.creds)
	if dom == nil {
		return nil
	}
	if checkInvariants {
		if renamedType.FileType() == 0 {
			panic(fmt.Sprintf("%T.RenameAt: zero renamedType", rp.mount.fs.impl))
		}
		if replaced != nil {
			if replacedType.FileType() == 0 {
				panic(fmt.Sprintf("%T.RenameAt: zero replacedType", rp.mount.fs.impl))
			}
		} else if replacedType != 0 || flags&linux.RENAME_EXCHANGE != 0 {
			panic(fmt.Sprintf("%T.RenameAt: replaced is nil with replacedType=%#x flags=%#x", rp.mount.fs.impl, replacedType, flags))
		}
		if err := CheckRenameFlags(flags); err != nil {
			panic(fmt.Sprintf("%T.RenameAt: invalid rename flags %#x: %v", rp.mount.fs.impl, flags, err))
		}
		if p := rp.parentOf(renamed); p != oldParent {
			panic(fmt.Sprintf("%T.RenameAt: renamed file has parent %p, not oldParent %p", rp.mount.fs.impl, p, oldParent))
		}
		if replaced != nil {
			if p := rp.parentOf(replaced); p != newParent {
				panic(fmt.Sprintf("%T.RenameAt: replaced file has parent %p, not newParent %p", rp.mount.fs.impl, p, newParent))
			}
		}
	}
	if flags&linux.RENAME_EXCHANGE != 0 && replaced == nil {
		return linuxerr.EACCES
	}
	oldAccessFS := landlockAccessFSForRemove(renamedType)
	newAccessFS := landlockAccessFSForCreate(renamedType)
	exchange := false
	if replaced != nil {
		newAccessFS |= landlockAccessFSForRemove(replacedType)
		if flags&linux.RENAME_EXCHANGE != 0 {
			oldAccessFS |= landlockAccessFSForCreate(replacedType)
			exchange = true
		}
	}
	if flags&linux.RENAME_WHITEOUT != 0 {
		oldAccessFS |= linux.LANDLOCK_ACCESS_FS_MAKE_REG
	}
	if oldParent == newParent {
		return rp.checkLandlock(ctx, dom, oldParent, oldAccessFS|newAccessFS)
	}
	if renamed == rp.mount.root {
		oldParent = renamed
	}
	if !exchange {
		replaced, replacedType = nil, 0
	}
	return rp.checkLandlockReparent(ctx, dom, oldParent, newParent, oldAccessFS, newAccessFS, renamed, renamedType, replaced, replacedType)
}

// checkLandlockReparent checks, against rp's Landlock domain dom, a link or
// rename that moves files between directories oldParent and newParent. toNew,
// a file of toNewType's type, moves from oldParent to newParent. toOld, a file
// of toOldType's type, moves from newParent to oldParent at the same time, or
// is nil.
//
// The rights that dom grants on a directory come from rules on the directory
// and on the directories that the ancestor walk from it visits (see
// LandlockDomain.CheckAccessFS). checkLandlockReparent makes these checks, in
// this order, and returns the error of the first that fails:
//
//  1. oldParent must grant the rights in oldAccessFS, and newParent those in
//     newAccessFS, in each layer that handles them. Otherwise, it returns
//     EACCES.
//  2. Each layer must grant LANDLOCK_ACCESS_FS_REFER on both oldParent and
//     newParent. A layer can grant REFER only if it handles REFER, so a domain
//     with a layer that does not handle REFER, such as a layer created with
//     Landlock ABI v1 rights, refuses every move. Otherwise, it returns EXDEV.
//  3. A moved file must gain no right in any layer: each right that applies
//     to the file's type (see landlockAccessFSForFileType), including REFER
//     for a directory, and that the layer grants on the file's new parent
//     must also be granted on its old parent, or by a rule on the file itself,
//     which moves with the file. For example, a regular file may move from a
//     directory that grants READ_FILE to one that does not, but not back. This
//     check is skipped if every layer grants every right that it handles on
//     both directories. Otherwise, it returns EXDEV.
//
// For the check of gained rights, the rule on the topmost directory of the
// walk, where the walk ends, does not count, unless the walk reaches that
// directory as the root of rp.Mount() from beneath it. For example, a rule on
// the root of the mount namespace counts toward the rights of checks 1 and 2
// for a move between two directories of a tmpfs mounted beneath it, but does
// not keep a moved file from gaining a right, while a rule on the root of the
// tmpfs, or on a directory between the two roots, does. The walk above the
// root of rp.Mount() is the same for both directories, so it is made once.
//
// Preconditions: dom == LandlockDomainOf(rp.Credentials()) != nil. oldParent
// is not newParent, except when toNew is rp.Mount().root linked into itself.
// oldParent, newParent, toNew and toOld (if not nil) are dentries of
// rp.Mount()'s filesystem. The caller holds references on them.
func (rp *ResolvingPath) checkLandlockReparent(ctx context.Context, dom *LandlockDomain, oldParent, newParent *Dentry, oldAccessFS, newAccessFS uint64, toNew *Dentry, toNewType linux.FileMode, toOld *Dentry, toOldType linux.FileMode) error {
	if rp.mount.IsInternal() {
		// No path reaches an internal mount, and the files on internal mounts
		// that tasks reach through file descriptors are not directories, so
		// no rename or link between directories gets here in practice. Allow
		// it, as CheckAccessFS and checkLandlockGate allow all access to files
		// reached through internal mounts.
		rp.flags |= rpflagsLandlockChecked
		return nil
	}
	if len(dom.rules) == 0 {
		if dom.handledAccessFSUnion&(oldAccessFS|newAccessFS) != 0 {
			return linuxerr.EACCES
		}
		return linuxerr.EXDEV
	}
	if !dom.everyLayerHandlesRefer {
		// A layer that does not handle REFER cannot grant it, so the move
		// fails with EXDEV once both parents grant the rights of check 1.
		if oldAccessFS != 0 {
			if err := dom.CheckAccessFS(ctx, VirtualDentry{mount: rp.mount, dentry: oldParent}, oldAccessFS, &rp.deferred); err != nil {
				return err
			}
		}
		if newAccessFS != 0 {
			if err := dom.CheckAccessFS(ctx, VirtualDentry{mount: rp.mount, dentry: newParent}, newAccessFS, &rp.deferred); err != nil {
				return err
			}
		}
		return linuxerr.EXDEV
	}
	c := landlockReparentCheckPool.Get().(*landlockReparentCheck)
	c.dom = dom
	c.oldAccessFS = oldAccessFS
	c.newAccessFS = newAccessFS
	c.toNew = toNew
	c.toOld = toOld
	c.toNewAccessFS = landlockAccessFSForFileType(toNewType)
	if toOld != nil {
		c.toOldAccessFS = landlockAccessFSForFileType(toOldType)
	} else {
		c.toOldAccessFS = 0
	}
	c.haveOwnGrants = false
	c.allChanged = false

	c.initInMount(rp.mount, oldParent, &c.old)
	c.initInMount(rp.mount, newParent, &c.new)

	// Evaluate in-mount rights before climbing past rp.Mount(). Every ancestor
	// above rp.Mount() adds identical rights to both parents (and promotes
	// rp.Mount().root equally for both), so once the check passes it remains
	// passing through the rest of the walk.
	c.err = c.check()
	if c.err != nil {
		walkLandlockMounts(ctx, &c.walk, rp.mount, nil /* d */, &rp.deferred)
	}
	err := c.err
	c.dom = nil
	c.toNew = nil
	c.toOld = nil
	c.walk.root = nil
	c.initTarget = nil
	c.initRoot = nil
	landlockReparentCheckPool.Put(c)
	if err == nil {
		rp.flags |= rpflagsLandlockChecked
	}
	return err
}

// landlockGrants holds, for each layer of a LandlockDomain, a set of
// filesystem rights.
type landlockGrants [linux.LANDLOCK_MAX_NUM_LAYERS]uint64

// add adds the rights that the rules of d on obj grant. obj may be nil.
func (g *landlockGrants) add(d *LandlockDomain, obj *LandlockObject) {
	if obj == nil {
		return
	}
	for _, ga := range d.rules[obj] {
		g[ga.layer] |= ga.accessFS
	}
}

// landlockDirGrants holds the per-layer filesystem rights accumulated for a
// directory during a reparenting check.
type landlockDirGrants struct {
	// all holds the rights granted on the directory and on every ancestor
	// visited so far.
	all landlockGrants

	// moved holds the rights that count toward the gained-rights check: all,
	// excluding the topmost directory of the walk unless reached as the mount
	// root from beneath.
	moved landlockGrants
}

// landlockReparentCheck holds the per-layer grants and walk state for
// evaluating a cross-directory link or rename against a LandlockDomain.
type landlockReparentCheck struct {
	walk landlockMountWalk
	dom  *LandlockDomain

	// oldAccessFS and newAccessFS are the rights that the old and the new
	// parent must grant.
	oldAccessFS uint64
	newAccessFS uint64

	// toNew and toOld are the moved dentries, loaded lazily into toNewOwn and
	// toOldOwn only when the gained-rights check runs. If toOld is nil,
	// toOldAccessFS is 0 and toOldOwn is unused. Only the elements of the
	// landlockGrants below for the layers of dom are valid.
	toNew         *Dentry
	toOld         *Dentry
	toNewAccessFS uint64
	toOldAccessFS uint64
	toNewOwn      landlockGrants
	toOldOwn      landlockGrants
	haveOwnGrants bool

	// old and new hold the accumulated grants for the old and new parents.
	old landlockDirGrants
	new landlockDirGrants

	// allChanged is true if old.all or new.all gained rights since the last
	// promotion into moved.
	allChanged bool

	// err is the result of the most recent check() evaluation.
	err error

	// In-mount initialization state for initInMount.
	initVisitFn     func(*Dentry) bool
	initTarget      *landlockDirGrants
	initRoot        *Dentry
	initPending     uint32
	initReachedRoot bool
}

var landlockReparentCheckPool = sync.Pool{
	New: func() any {
		c := &landlockReparentCheck{}
		c.walk.init(c, c.visitDentry)
		c.initVisitFn = c.visitInitDentry
		return c
	},
}

// visitInitDentry is the FilesystemImpl.WalkAncestors callback of initInMount.
// It adds the rights granted on cur to c.initTarget.all, and stops the walk
// when every layer grants all the rights that it handles, or at c.initRoot.
func (c *landlockReparentCheck) visitInitDentry(cur *Dentry) bool {
	if obj := cur.LookupLandlockObject(); obj != nil {
		for _, ga := range c.dom.rules[obj] {
			layer := ga.layer
			c.initTarget.all[layer] |= ga.accessFS
			bit := uint32(1) << layer
			if c.initPending&bit != 0 && c.dom.handledAccessFS[layer]&^c.initTarget.all[layer] == 0 {
				c.initPending &^= bit
			}
		}
		if c.initPending == 0 {
			return false
		}
	}
	if cur == c.initRoot {
		c.initReachedRoot = true
		return false
	}
	return true
}

// initInMount collects the rights granted on dir and its ancestors inside mnt
// into g. If dir is outside the subtree exposed by mnt, mnt.root's grants are
// added to g.all only and c.allChanged is marked so climbing past mnt promotes
// them into g.moved.
func (c *landlockReparentCheck) initInMount(mnt *Mount, dir *Dentry, g *landlockDirGrants) {
	dom := c.dom
	n := len(dom.handledAccessFS)
	clear(g.all[:n])
	c.initTarget = g
	c.initRoot = mnt.root
	c.initReachedRoot = false
	// Every layer handles LANDLOCK_ACCESS_FS_REFER here, so every layer has
	// non-zero handledAccessFS.
	c.initPending = (uint32(1) << len(dom.handledAccessFS)) - 1
	mnt.fs.impl.WalkAncestors(dir, c.initVisitFn)
	c.initTarget = nil
	c.initRoot = nil
	copy(g.moved[:n], g.all[:n])
	if !c.initReachedRoot && c.initPending != 0 && mnt.root != nil {
		if obj := mnt.root.LookupLandlockObject(); obj != nil {
			if grants := dom.rules[obj]; len(grants) > 0 {
				for _, ga := range grants {
					g.all[ga.layer] |= ga.accessFS
				}
				c.allChanged = true
			}
		}
	}
}

// visitDentry is the FilesystemImpl.WalkAncestors callback of c.walk.
func (c *landlockReparentCheck) visitDentry(cur *Dentry) bool {
	w := &c.walk
	if w.skipStart {
		// cur is the directory covered by the previous mount.
		w.skipStart = false
		return true
	}
	// visitObject does nothing for a nil obj unless grants await promotion.
	if obj := cur.LookupLandlockObject(); (obj != nil || c.allChanged) && !c.visitObject(obj) {
		w.satisfied = true
		return false
	}
	if cur == w.root {
		w.reachedRoot = true
		return false
	}
	return true
}

// visitObject promotes any unpromoted grants into moved, adds obj's grants to
// both parents' all sets, and re-evaluates check() only when the grants
// changed. Returns false once the reparenting is allowed.
func (c *landlockReparentCheck) visitObject(obj *LandlockObject) bool {
	changed := false
	if c.allChanged {
		n := len(c.dom.handledAccessFS)
		copy(c.old.moved[:n], c.old.all[:n])
		copy(c.new.moved[:n], c.new.all[:n])
		c.allChanged = false
		changed = true
	}
	if obj != nil {
		if grants := c.dom.rules[obj]; len(grants) > 0 {
			for _, g := range grants {
				c.old.all[g.layer] |= g.accessFS
				c.new.all[g.layer] |= g.accessFS
			}
			c.allChanged = true
			changed = true
		}
	}
	if !changed {
		return true
	}
	c.err = c.check()
	return c.err != nil
}

// check evaluates the make/remove, REFER, and gained-rights conditions against
// the accumulated grants in c, returning EACCES, EXDEV, or nil.
func (c *landlockReparentCheck) check() error {
	dom := c.dom
	referDenied := false
	allGranted := true
	for i, h := range dom.handledAccessFS {
		oldAll := c.old.all[i]
		newAll := c.new.all[i]
		if h&c.oldAccessFS&^oldAll != 0 || h&c.newAccessFS&^newAll != 0 {
			return linuxerr.EACCES
		}
		if oldAll&newAll&linux.LANDLOCK_ACCESS_FS_REFER == 0 {
			referDenied = true
		}
		if h&^(oldAll&newAll) != 0 {
			allGranted = false
		}
	}
	if referDenied {
		return linuxerr.EXDEV
	}
	if allGranted {
		return nil
	}
	if !c.haveOwnGrants {
		c.haveOwnGrants = true
		n := len(dom.handledAccessFS)
		clear(c.toNewOwn[:n])
		c.toNewOwn.add(dom, c.toNew.LookupLandlockObject())
		if c.toOld != nil {
			clear(c.toOldOwn[:n])
			c.toOldOwn.add(dom, c.toOld.LookupLandlockObject())
		}
	}
	for i := range dom.handledAccessFS {
		if c.new.moved[i]&c.toNewAccessFS&^(c.old.moved[i]|c.toNewOwn[i]) != 0 {
			return linuxerr.EXDEV
		}
		if c.old.moved[i]&c.toOldAccessFS&^(c.new.moved[i]|c.toOldOwn[i]) != 0 {
			return linuxerr.EXDEV
		}
	}
	return nil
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
	if err := dom.CheckAccessFS(ctx, VirtualDentry{mount: rp.mount, dentry: d}, reqAccessFS, &rp.deferred); err != nil {
		return err
	}
	rp.flags |= rpflagsLandlockChecked
	return nil
}

// walkLandlockMounts runs the ancestor walk from d reached through mnt and
// passes the LandlockObject of each visited file to w.visitor. It returns true
// once w.visitor stops the walk early, or false if the walk ends first.
// References that the walk takes on mounts and mount points go to deferred.
//
// If d is non-nil, the walk visits d and its ancestors up to mnt's root. At
// mnt's root (or immediately if d is nil), it continues at mnt's mount point
// in the parent mount, skipping the covered directory itself. It ends at the
// root of the mount namespace, or after the root of a mount that has no
// parent.
//
// Preconditions: deferred != nil. The caller holds a reference on mnt, and on
// d if d != nil.
func walkLandlockMounts(ctx context.Context, w *landlockMountWalk, mnt *Mount, d *Dentry, deferred *DeferredDecRefs) bool {
	w.skipStart = false
	for {
		if d != nil {
			w.root = mnt.root
			w.satisfied = false
			w.reachedRoot = false
			mnt.fs.impl.WalkAncestors(d, w.visitFn)
			w.root = nil
			if w.satisfied {
				return true
			}
			if !w.reachedRoot && mnt.root != nil {
				// The walk reached the top of the filesystem without passing
				// mnt's root, so d is outside the subtree that mnt exposes: d was
				// moved out of a bind mount's subtree after it was reached through
				// the bind mount. d is still reached through mnt, so visit mnt's
				// root as if d were beneath it, then continue at mnt's mount point.
				if !w.visitor.visitObject(mnt.root.LookupLandlockObject()) {
					return true
				}
			}
		}

		// getMountpointAt skips mounts stacked directly on the root of their
		// parent mount. An empty vfsroot makes it climb past the task's root
		// directory.
		next := mnt.vfs.getMountpointAt(ctx, mnt, VirtualDentry{}, deferred)
		if !next.Ok() {
			return false
		}
		deferred.add(next.mount)
		deferred.add(next.dentry)
		if next.dentry == next.mount.root {
			// The covered directory is the root of a mount that has no
			// parent, so it has no parent to visit.
			return false
		}
		mnt = next.mount
		d = next.dentry
		w.skipStart = true
	}
}
