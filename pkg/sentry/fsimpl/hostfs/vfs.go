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

package hostfs

import (
	"errors"
	"hash/fnv"
	"strings"
	"sync"
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/chunkcache"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const (
	// pruneThreshold is the dentry count above which the cache drops
	// unreferenced leaves. Dentries are cheap to rebuild from the host.
	pruneThreshold = 1 << 16

	// virtualInoBit marks inode numbers of virtual symlinks. Host inode
	// numbers never use the top bit on APFS, NTFS, or ext4.
	virtualInoBit = uint64(1) << 63
)

// InternalFilesystemOptions may be passed as vfs.GetFilesystemOptions.InternalData
// to mount an already-opened *Workspace prior to hostlockdown.Apply().
//
// +stateify savable
type InternalFilesystemOptions struct {
	// Workspace is the host directory or file of the mount. GetFilesystem
	// fails without it.
	Workspace *Workspace `state:"nosave"`
	UniqueID  checkpoint.ResourceID
	// RestoreMode has no effect. The field stays so that the saved form of
	// the type does not change.
	RestoreMode bool
}

// FilesystemType implements vfs.FilesystemType for hostfs.
//
// +stateify savable
type FilesystemType struct{}

// Name implements vfs.FilesystemType.Name.
func (FilesystemType) Name() string {
	return Name
}

// Release implements vfs.FilesystemType.Release.
func (FilesystemType) Release(ctx context.Context) {}

// GetFilesystem implements vfs.FilesystemType.GetFilesystem.
func (fsType FilesystemType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	ws, uniqueID, err := resolveWorkspaceForMount(opts)
	if err != nil {
		return nil, nil, err
	}
	// The caller owns ws, so a failed mount does not close it.
	fail := func(err error) (*vfs.Filesystem, *vfs.Dentry, error) {
		return nil, nil, err
	}

	rootEntry, err := ws.lookup(".")
	if err != nil {
		return fail(translateHostError(err))
	}
	devMinor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		return fail(err)
	}
	hfs := &filesystem{
		ws:         ws,
		devMinor:   devMinor,
		uniqueID:   uniqueID,
		singleFile: ws.SingleFile(),
		inodes:     make(map[inodeKey]*inode),
		liveInodes: make(map[*inode]struct{}),
		pruneAt:    pruneThreshold,
		openFDs:    make(map[*regularFD]struct{}),
	}
	hfs.vfsfs.Init(vfsObj, fsType, hfs)
	hfs.mu.Lock()
	hfs.root = hfs.newDentryLocked(nil, "", ".", hfs.inodeForLocked(rootEntry, ".", true))
	// One reference for the filesystem and one for the mount.
	hfs.root.refs.Add(1)
	hfs.mu.Unlock()
	return &hfs.vfsfs, &hfs.root.vfsd, nil
}

// resolveWorkspaceForMount returns the workspace that the Sentry opened for
// this mount. A mount without that workspace fails. A source path cannot
// select a host directory, because the caller of mount(2) controls that path.
func resolveWorkspaceForMount(opts vfs.GetFilesystemOptions) (*Workspace, checkpoint.ResourceID, error) {
	internalOpts, ok := opts.InternalData.(InternalFilesystemOptions)
	if !ok || internalOpts.Workspace == nil {
		return nil, checkpoint.ResourceID{}, linuxerr.EINVAL
	}
	return internalOpts.Workspace, internalOpts.UniqueID, nil
}

// filesystem implements vfs.FilesystemImpl. The host is the source of truth.
// A path step revalidates against the workspace when its cached result has
// expired or a mutation dropped it. The dentry tree also keeps object identity
// stable for open files, mounts, and watches. The consistency contract is in
// lookupChildLocked.
// +stateify savable
type filesystem struct {
	vfsfs            vfs.Filesystem
	ws               *Workspace `state:"nosave"`
	ownsWS           bool
	devMinor         uint32
	uniqueID         checkpoint.ResourceID
	singleFile       bool
	preserveSavedTmp bool `state:"nosave"`

	// mu protects the dentry tree, dentry names and paths, the inode map, and
	// pending. Lock order: filesystem.mu, then Workspace.mu, then inode locks.
	// Mapping reopen may acquire Workspace.mu under mm.mappingMu or overlay
	// mapsMu, so Workspace.mu must never acquire mm.mappingMu, mm.activeMu,
	// fileData.MapsMu, or vfs.mountMu. ancestryMu comes after all of them.
	mu sync.RWMutex `state:"nosave"`

	// ancestryMu protects the parent, name, path, and dead flag of each dentry
	// for readers without mu. Those readers are IsDescendant, PrependPath,
	// InotifyWithParent, and the host operations of open files.
	// A writer of these fields holds mu and ancestryMu. The VFS lock order
	// (pkg/sentry/vfs/vfs.go) puts the locks of IsDescendant, PrependPath,
	// and InotifyWithParent last. For example, the VFS calls IsDescendant
	// with its mount lock held, and a rename or an unlink holds mu while it
	// waits for that lock. So these methods do not take mu, and a holder of
	// ancestryMu takes no other lock.
	ancestryMu sync.RWMutex `state:"nosave"`

	root       *dentry
	inodes     map[inodeKey]*inode
	liveInodes map[*inode]struct{}
	// pending holds references returned by the VFS that must be dropped after
	// mu is released, because dropping them can release this filesystem.
	pending []decRefer `state:"nosave"`

	dentryCount int
	pruneAt     int

	// openFDsMu is a leaf lock protecting openFDs.
	openFDsMu sync.Mutex `state:"nosave"`
	openFDs   map[*regularFD]struct{}

	// hasWatches is a monotonic latch set when any guest inotify watch is
	// attached on this mount (or restored during CompleteRestore). It lets
	// InotifyWithParent skip parent/self watch scans with one atomic load on
	// mounts that never install watches while eliminating AddWatch/OnZeroWatches
	// event-loss races.
	hasWatches atomic.Bool `state:"nosave"`
}

// decRefer is the part of refs.RefCounter that hostfs needs. The VFS returns
// reference lists in that type.
type decRefer interface {
	DecRef(ctx context.Context)
}

// deferDecRef queues references that the VFS handed back, to drop after mu is
// released.
func deferDecRef[T decRefer](fs *filesystem, list []T) {
	for _, r := range list {
		fs.pending = append(fs.pending, r)
	}
}

// lock takes fs.mu for writing.
//
// +checklocksacquire:fs.mu
func (fs *filesystem) lock() {
	fs.mu.Lock()
}

// unlock releases fs.mu and drops the references that deferDecRef collected.
//
// +checklocksrelease:fs.mu
func (fs *filesystem) unlock(ctx context.Context) {
	pending := fs.pending
	fs.pending = nil
	fs.mu.Unlock()
	for _, r := range pending {
		r.DecRef(ctx)
	}
}

// rlock takes fs.mu for reading.
//
// +checklocksacquireread:fs.mu
func (fs *filesystem) rlock() {
	fs.mu.RLock()
}

// runlock releases a read lock on fs.mu.
//
// +checklocksreleaseread:fs.mu
func (fs *filesystem) runlock() {
	fs.mu.RUnlock()
}

// snapshotInodes returns all unique live and mapped inodes in the filesystem.
func (fs *filesystem) snapshotInodes() []*inode {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	capHint := max(len(fs.inodes), len(fs.liveInodes))
	inodes := make([]*inode, 0, capHint)
	seen := make(map[*inode]struct{}, capHint)
	for _, ino := range fs.inodes {
		seen[ino] = struct{}{}
		inodes = append(inodes, ino)
	}
	for ino := range fs.liveInodes {
		if _, ok := seen[ino]; !ok {
			seen[ino] = struct{}{}
			inodes = append(inodes, ino)
		}
	}
	return inodes
}

// Release implements vfs.FilesystemImpl.Release.
func (fs *filesystem) Release(ctx context.Context) {
	if fs.ws != nil {
		for _, ino := range fs.snapshotInodes() {
			if err := ino.syncData(); err != nil {
				ctx.Warningf("hostfs: write back mapped data at unmount: %v", err)
			}
		}
		if err := fs.ws.Sync(); err != nil {
			ctx.Warningf("hostfs: flush metadata at unmount: %v", err)
		}
	}
	fs.mu.Lock()
	if fs.root != nil {
		fs.root.decRefLocked()
	}
	fs.mu.Unlock()
	fs.vfsfs.VirtualFilesystem().PutAnonBlockDevMinor(fs.devMinor)
	if fs.ownsWS && fs.ws != nil {
		_ = fs.ws.Close()
	}
}

// DrainDentryCache implements vfs.FilesystemImpl.DrainDentryCache.
func (fs *filesystem) DrainDentryCache(ctx context.Context) error {
	return linuxerr.EOPNOTSUPP
}

// Sync implements vfs.FilesystemImpl.Sync. It writes back mapped file data and
// flushes the metadata table, and it reports every failure.
func (fs *filesystem) Sync(ctx context.Context) error {
	var errs []error
	for _, ino := range fs.snapshotInodes() {
		if err := ino.syncFile(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := fs.ws.Sync(); err != nil {
		errs = append(errs, err)
	}
	return translateHostError(errors.Join(errs...))
}

// inode is the identity of a host file. Hard links share one inode through the
// filesystem inode map, so they share locks, watches, and the mapped-page
// cache. A virtual symlink has an inode of its own.
// +stateify savable
type inode struct {
	fs      *filesystem
	id      hostID
	key     inodeKey
	virtual bool
	kind    hostKind
	ino     uint64

	// refs counts the dentries that name this inode. Protected by fs.mu.
	refs int

	// dentries lists every live dentry referencing this inode. Writers hold
	// fs.mu and fs.ancestryMu; lock-free readers hold fs.ancestryMu.
	dentries []*dentry `state:"nosave"`

	locks    vfs.FileLocks
	watches  vfs.Watches
	landlock vfs.LandlockFileSlot

	// attrMu protects cur, the last entry observed for this inode, and the
	// validity of cur. Unlinked files keep serving their last attributes to
	// open file descriptors.
	attrMu     sync.Mutex `state:"nosave"`
	cur        entry
	metaValid  bool   `state:"nosave"`
	timesStale bool   `state:"nosave"`
	metaUntil  int64  `state:"nosave"`
	metaSeq    uint64 `state:"nosave"`
	metaEpoch  uint64 `state:"nosave"`

	// negChildren holds the names that a lookup in this directory did not
	// find, so a repeated lookup makes no host call. negUntil ends the life of
	// the whole set. Protected by fs.mu.
	negChildren map[string]struct{} `state:"nosave"`
	negUntil    int64               `state:"nosave"`
	negEpoch    uint64              `state:"nosave"`

	// createFirst is set on a directory when the last O_CREAT open in it
	// created a new file, and cleared when a create-first attempt found the
	// name taken. While it is set, an O_CREAT open of an uncached name tries
	// the host create before any lookup. Protected by fs.mu.
	createFirst bool `state:"nosave"`

	// wmu serialises writes so that O_APPEND is atomic.
	wmu sync.Mutex `state:"nosave"`

	data fileData

	// writeCount tracks the processes that execute this file, which blocks
	// every write to it. Hard links share the count. See exec_busy.go.
	writeCount vfs.WriteCount

	// unlinked reports that no name in the namespace reaches the inode any
	// more.
	unlinked atomicbitops.Bool

	// tmp holds the host state of an O_TMPFILE, or nil. Writers hold fs.mu
	// and fs.ancestryMu; readers without fs.mu hold fs.ancestryMu.
	tmp *tmpFile
	// tmpNamed mirrors tmp != nil && tmp.named() for readers holding attrMu
	// or wmu without taking fs.mu.
	tmpNamed atomicbitops.Bool `state:"nosave"`

	savedRel string
	// savedTmpRel names the staged unlinked backing file during save/restore.
	// Writers hold fs.ancestryMu; readers without fs.mu hold fs.ancestryMu.
	savedTmpRel string

	// special holds the in-memory state of a socket, a FIFO, or a device
	// node. See special_node.go.
	special specialState

	// guest records the host state that the last guest write produced.
	guest guestState `state:"nosave"`

	// dirLinks caches the counted link count of a directory on a host that
	// does not count directory links. See dirlinks.go.
	dirLinks dirLinkCache `state:"nosave"`
}

func (i *inode) snapshot() entry {
	i.attrMu.Lock()
	defer i.attrMu.Unlock()
	return i.cur
}

func (i *inode) update(e entry) {
	i.attrMu.Lock()
	i.cur = e
	i.attrMu.Unlock()
}

// metaFresh reports whether cur is valid at time now, with current size and
// times.
func (i *inode) metaFresh(now int64) bool {
	epoch := i.fs.ws.metaEpoch.Load()
	i.attrMu.Lock()
	defer i.attrMu.Unlock()
	return i.metaValid && !i.timesStale && now < i.metaUntil && i.metaEpoch == epoch
}

// identityFresh reports whether cur names the right host object, with the
// right mode and owner, at time now. The size and the times can be stale.
func (i *inode) identityFresh(now int64) bool {
	epoch := i.fs.ws.metaEpoch.Load()
	i.attrMu.Lock()
	defer i.attrMu.Unlock()
	return i.metaValid && now < i.metaUntil && i.metaEpoch == epoch
}

// markDataChanged records that a write changed the size and the times of the
// host file.
func (i *inode) markDataChanged() {
	i.attrMu.Lock()
	i.timesStale = true
	i.metaSeq++
	i.attrMu.Unlock()
}

// noteChildrenChanged records that the guest added or removed a name in this
// directory. The size, link count and times of the host directory changed;
// its identity, mode and owner did not, so a path walk through it still needs
// no host call while identityFresh holds.
func (i *inode) noteChildrenChanged() {
	i.markDataChanged()
}

// invalidateMeta marks cur as stale.
func (i *inode) invalidateMeta() {
	i.attrMu.Lock()
	i.metaValid = false
	i.metaSeq++
	i.attrMu.Unlock()
}

// beginMeta returns the token that commitMeta needs.
func (i *inode) beginMeta() uint64 {
	i.attrMu.Lock()
	defer i.attrMu.Unlock()
	return i.metaSeq
}

// commitMeta stores e and marks it valid until the given time, unless a
// mutation invalidated the inode after beginMeta returned seq. A zero until
// represents unsynced attributes and is never committed.
func (i *inode) commitMeta(e entry, seq uint64, until int64) {
	if until == 0 {
		return
	}
	epoch := i.fs.ws.metaEpoch.Load()
	i.attrMu.Lock()
	i.cur = e
	if i.metaSeq == seq {
		i.metaValid = true
		i.timesStale = false
		i.metaUntil = until
		i.metaEpoch = epoch
	}
	i.attrMu.Unlock()
}

// markValid marks cur of a new inode as valid until the given time.
func (i *inode) markValid(until int64) {
	epoch := i.fs.ws.metaEpoch.Load()
	i.attrMu.Lock()
	i.metaValid = true
	i.metaUntil = until
	i.metaEpoch = epoch
	i.attrMu.Unlock()
}

// maxNegChildren bounds the negative entries of one directory.
const maxNegChildren = 1024

// negHit reports whether a lookup of name in this directory failed recently.
// Callers hold fs.mu for writing.
func (i *inode) negHit(name string, now int64) bool {
	if len(i.negChildren) == 0 {
		return false
	}
	if now >= i.negUntil || i.negEpoch != i.fs.ws.metaEpoch.Load() {
		i.negChildren = nil
		return false
	}
	_, ok := i.negChildren[name]
	return ok
}

// negHitReadOnly reports whether a lookup of name in this directory failed
// recently without mutating negChildren. Callers hold fs.mu for reading.
func (i *inode) negHitReadOnly(name string, now int64) bool {
	if len(i.negChildren) == 0 {
		return false
	}
	if now >= i.negUntil || i.negEpoch != i.fs.ws.metaEpoch.Load() {
		return false
	}
	_, ok := i.negChildren[name]
	return ok
}

// negAdd records that name does not exist in this directory. Callers hold
// fs.mu.
func (i *inode) negAdd(name string, now int64) {
	epoch := i.fs.ws.metaEpoch.Load()
	if len(i.negChildren) == 0 || now >= i.negUntil || i.negEpoch != epoch {
		i.negChildren = make(map[string]struct{})
		i.negUntil = now + int64(cacheTTL)
		i.negEpoch = epoch
	} else if len(i.negChildren) >= maxNegChildren {
		clear(i.negChildren)
	}
	i.negChildren[name] = struct{}{}
}

// negDel forgets the negative entry of name. Callers hold fs.mu.
func (i *inode) negDel(name string) {
	delete(i.negChildren, name)
}

func (i *inode) mode() linux.FileMode {
	i.attrMu.Lock()
	defer i.attrMu.Unlock()
	return linux.FileMode(i.cur.attr.Mode)
}

func (i *inode) isDir() bool {
	return i.kind == hostKindDir
}

func (i *inode) isSymlink() bool {
	return i.kind == hostKindSymlink
}

func (i *inode) isRegular() bool {
	return i.kind == hostKindRegular
}

func (i *inode) checkPermissions(creds *auth.Credentials, ats vfs.AccessTypes) error {
	e := i.snapshot()
	return vfs.GenericCheckPermissions(creds, ats, linux.FileMode(e.attr.Mode), nil, auth.KUID(e.attr.UID), auth.KGID(e.attr.GID))
}

func (i *inode) isVirtual() bool {
	i.attrMu.Lock()
	defer i.attrMu.Unlock()
	return i.virtual
}

func (i *inode) identity() (virtual bool, id hostID) {
	i.attrMu.Lock()
	defer i.attrMu.Unlock()
	return i.virtual, i.id
}

func (i *inode) mapIdentity() (virtual bool, key inodeKey) {
	i.attrMu.Lock()
	defer i.attrMu.Unlock()
	return i.virtual, i.key
}

func (i *inode) inoNum() uint64 {
	i.attrMu.Lock()
	defer i.attrMu.Unlock()
	return i.ino
}

// replacedBy reports whether info describes a newer host file that reuses the
// inode number of the file that i stands for. ext4 gives the number of a deleted
// file to the next new file. Only fid tells the two apart, because it holds the
// birth time on Linux. Without a usable fid on both sides, the number decides.
func (i *inode) replacedBy(info hostInfo) bool {
	i.attrMu.Lock()
	defer i.attrMu.Unlock()
	return i.replacedByLocked(info)
}

func (i *inode) replacedByLocked(info hostInfo) bool {
	return i.key.fidOK && info.fidOK && i.key.fid != info.fid
}

func (i *inode) matches(e entry) bool {
	if i.fs.ws.single != "" {
		// The only inode is the root, which stands for the name of the bound
		// file. A host editor can replace the file under that name.
		return !e.virtual && e.info.kind == i.kind
	}
	i.attrMu.Lock()
	defer i.attrMu.Unlock()
	if i.virtual != e.virtual {
		return false
	}
	return i.virtual || (i.id == e.info.id && i.kind == e.info.kind && !i.replacedByLocked(e.info))
}

// demoteToVirtualLocked converts a live host-symlink inode into a virtual
// symlink inode in place without detaching its dentry. Callers hold fs.mu.
func (fs *filesystem) demoteToVirtualLocked(ino *inode, rel string, e entry) {
	ino.attrMu.Lock()
	virtual, oldKey := ino.virtual, ino.key
	ino.virtual = true
	ino.id = hostID{}
	ino.key = inodeKey{}
	ino.ino = virtualInoFor(rel)
	ino.cur = e
	ino.metaValid = false
	ino.metaSeq++
	ino.attrMu.Unlock()
	if !virtual && fs.inodes[oldKey] == ino {
		delete(fs.inodes, oldKey)
	}
}

// rebindHostSymlinkLocked updates a cached host-symlink inode after rollback
// re-materialized the link with a new host inode identity. Callers hold fs.mu.
func (fs *filesystem) rebindHostSymlinkLocked(ino *inode, e entry) {
	newKey := inodeKeyFor(e.info)
	ino.attrMu.Lock()
	virtual, oldKey := ino.virtual, ino.key
	ino.virtual = false
	ino.id = e.info.id
	ino.key = newKey
	ino.ino = e.info.id.ino
	ino.cur = e
	ino.metaValid = false
	ino.metaSeq++
	ino.attrMu.Unlock()
	if !virtual && fs.inodes[oldKey] == ino {
		delete(fs.inodes, oldKey)
	}
}

// applyDemotedSymlinksLocked updates any cached symlink dentry/inode whose
// backing representation changed during a rename or exchange. Callers hold fs.mu.
func (fs *filesystem) applyDemotedSymlinksLocked(demoted []demotedSymlink) {
	for _, ds := range demoted {
		d := fs.findCachedDentryLocked(ds.rel)
		if d == nil || !d.inode.isSymlink() {
			continue
		}
		if ds.entry.virtual {
			fs.demoteToVirtualLocked(d.inode, ds.rel, ds.entry)
		} else {
			fs.rebindHostSymlinkLocked(d.inode, ds.entry)
		}
	}
}

// findCachedDentryLocked walks cached children from fs.root to rel without
// making any host call. Callers hold fs.mu.
func (fs *filesystem) findCachedDentryLocked(rel string) *dentry {
	if fs.root == nil || rel == "" {
		return nil
	}
	if rel == "." {
		return fs.root
	}
	d := fs.root
	for _, part := range strings.Split(rel, "/") {
		if d.children == nil {
			return nil
		}
		d = d.children[part]
		if d == nil {
			return nil
		}
	}
	return d
}

// syncData writes back mapped file data and reports any earlier write-back
// failure that no caller observed.
func (i *inode) syncData() error {
	return i.data.SyncData()
}

// destroy releases the resources of an inode with no dentries left.
func (i *inode) destroy() {
	if i.fs.ws != nil {
		i.fs.ws.watchForget(i)
		if !i.fs.preserveSavedTmp && i.savedTmpRel != "" && (i.tmp == nil || !i.tmp.named()) {
			i.fs.ws.removeEphemeral(i.savedTmpRel)
		}
	}
	i.data.release()
	i.releaseTmp()
}

// virtualInoFor derives the inode number of a virtual symlink from its path.
func virtualInoFor(rel string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(rel))
	return h.Sum64() | virtualInoBit
}

// inodeForLocked returns the inode for e, creating it when no dentry names
// the host file yet. When updateExisting is false (for example an unsynced
// client-cache lookup), an existing live inode keeps its current attributes.
func (fs *filesystem) inodeForLocked(e entry, rel string, updateExisting bool) *inode {
	// Symbolic links do not share file data, locks, or mappings, and keeping
	// one inode per symlink dentry prevents a demotion from mutating a
	// pre-existing hard-linked sibling symlink.
	key := inodeKeyFor(e.info)
	if !e.virtual && e.info.kind != hostKindSymlink {
		// An unlinked inode never names a file of the host again. The host
		// can reuse its inode number once nothing holds the file open.
		// A host process can also delete the file while a dentry or an open FD
		// still names its inode. The new file then gets an inode of its own.
		if ino, ok := fs.inodes[key]; ok && ino.kind == e.info.kind && !ino.unlinked.Load() && !ino.replacedBy(e.info) {
			if updateExisting {
				ino.update(e)
			}
			return ino
		}
	}
	ino := &inode{
		fs:      fs,
		id:      e.info.id,
		key:     key,
		virtual: e.virtual,
		kind:    e.info.kind,
		ino:     e.info.id.ino,
		cur:     e,
	}
	if e.virtual {
		ino.ino = virtualInoFor(rel)
		ino.key = inodeKey{}
	} else if e.info.kind != hostKindSymlink {
		fs.inodes[key] = ino
	}
	if fs.liveInodes == nil {
		fs.liveInodes = make(map[*inode]struct{})
	}
	fs.liveInodes[ino] = struct{}{}
	ino.data.init(ino)
	ino.initSpecial(e)
	return ino
}

// dentry implements vfs.DentryImpl.
//
// +stateify savable
type dentry struct {
	vfsd vfs.Dentry
	// refs counts the VFS and file description references, plus one for the
	// parent's child map and one for every cached child.
	refs atomicbitops.Int64
	fs   *filesystem

	// fs.mu protects parent, name, and relPath. A writer also holds
	// fs.ancestryMu, so a reader that does not hold fs.mu holds
	// fs.ancestryMu. See filesystem.ancestryMu.
	parent  *dentry
	name    string
	relPath string

	// fs.mu protects inode, children, and dead. A writer of dead on a dentry
	// that other goroutines can reach also holds fs.ancestryMu, because
	// PrependPath reads dead under fs.ancestryMu.
	inode    *inode
	children map[string]*dentry
	dead     bool
}

func (fs *filesystem) newDentryLocked(parent *dentry, name, rel string, ino *inode) *dentry {
	d := &dentry{
		fs:      fs,
		parent:  parent,
		name:    name,
		relPath: rel,
		inode:   ino,
	}
	d.vfsd.Init(d)
	d.refs.Store(1)
	ino.refs++
	fs.ancestryMu.Lock()
	ino.dentries = append(ino.dentries, d)
	fs.ancestryMu.Unlock()
	fs.dentryCount++
	if parent != nil {
		parent.refs.Add(1)
		if parent.children == nil {
			parent.children = make(map[string]*dentry)
		}
		parent.children[name] = d
	}
	return d
}

// path returns the workspace path of d for a caller that does not hold fs.mu.
func (d *dentry) path() string {
	d.fs.ancestryMu.RLock()
	defer d.fs.ancestryMu.RUnlock()
	return d.relPath
}

// names returns the parent and the name of d for a caller that does not hold
// fs.mu.
func (d *dentry) names() (parent *dentry, name string) {
	d.fs.ancestryMu.RLock()
	defer d.fs.ancestryMu.RUnlock()
	return d.parent, d.name
}

// IncRef implements vfs.DentryImpl.IncRef.
func (d *dentry) IncRef() {
	d.refs.Add(1)
}

// TryIncRef implements vfs.DentryImpl.TryIncRef.
func (d *dentry) TryIncRef() bool {
	return chunkcache.TryIncRef(&d.refs)
}

// DecRef implements vfs.DentryImpl.DecRef.
func (d *dentry) DecRef(ctx context.Context) {
	if d.refs.Add(-1) == 0 {
		d.fs.lock()
		d.fs.destroyLocked(d)
		d.fs.unlock(ctx)
	}
}

func (d *dentry) decRefLocked() {
	if d.refs.Add(-1) == 0 {
		d.fs.destroyLocked(d)
	}
}

// destroyLocked frees a dentry that no reference reaches any more.
func (fs *filesystem) destroyLocked(d *dentry) {
	fs.dentryCount--
	ino := d.inode
	fs.ancestryMu.Lock()
	for i, cur := range ino.dentries {
		if cur == d {
			last := len(ino.dentries) - 1
			ino.dentries[i] = ino.dentries[last]
			ino.dentries[last] = nil
			ino.dentries = ino.dentries[:last]
			break
		}
	}
	fs.ancestryMu.Unlock()
	ino.refs--
	if ino.refs == 0 {
		delete(fs.liveInodes, ino)
		virtual, key := ino.mapIdentity()
		if !virtual && fs.inodes[key] == ino {
			delete(fs.inodes, key)
		}
		ino.destroy()
	}
	if d.parent != nil {
		d.parent.decRefLocked()
	}
}
