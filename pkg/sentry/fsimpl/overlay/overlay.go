// Copyright 2020 The gVisor Authors.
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

// Package overlay provides an overlay filesystem implementation, which
// synthesizes a filesystem by composing one or more immutable filesystems
// ("lower layers") with an optional mutable filesystem ("upper layer").
//
// Lock order:
//
//	directoryFD.mu / regularFileFD.mu
//		filesystem.renameMu
//			dentry.dirMu
//		    dentry.copyMu
//		      filesystem.devMu
//		      *** "memmap.Mappable/MappingIdentity locks" below this point
//		      dentry.mapsMu
//		        *** "memmap.Mappable locks taken by Translate" below this point
//		        dentry.dataMu
//		      filesystem.ancestryMu
//		      vfs.Filesystem.landlockMu (taken by vfs.Filesystem.ShareLandlockObject)
//
// Locking dentry.dirMu in multiple dentries requires that parent dentries are
// locked before child dentries, and that filesystem.renameMu is locked to
// stabilize this relationship.
//
// Locks on an outer stacked overlay filesystem (higher stackDepth) precede
// locks on an inner overlay filesystem (lower stackDepth).
package overlay

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/cleanup"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/refs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
)

// Name is the default filesystem name.
const Name = "overlay"

// FilesystemType implements vfs.FilesystemType.
//
// +stateify savable
type FilesystemType struct{}

// Name implements vfs.FilesystemType.Name.
func (FilesystemType) Name() string {
	return Name
}

// Release implements FilesystemType.Release.
func (FilesystemType) Release(ctx context.Context) {}

// FilesystemOptions may be passed as vfs.GetFilesystemOptions.InternalData to
// FilesystemType.GetFilesystem.
//
// +stateify savable
type FilesystemOptions struct {
	// Callers passing FilesystemOptions to
	// overlay.FilesystemType.GetFilesystem() are responsible for ensuring that
	// the vfs.Mounts comprising the layers of the overlay filesystem do not
	// contain submounts.

	// If UpperRoot.Ok(), it is the root of the writable upper layer of the
	// overlay.
	UpperRoot vfs.VirtualDentry

	// LowerRoots contains the roots of the immutable lower layers of the
	// overlay. LowerRoots is immutable.
	LowerRoots []vfs.VirtualDentry

	// DirDevMajor and DirDevMinor, when DirDevMajor is not 0, are the device
	// numbers that the directories of the overlay report as st_dev. The
	// default is an anonymous number. The root file system of a sandbox sets
	// them to the number of its disk (see dirdev_xplat.go).
	DirDevMajor, DirDevMinor uint32

	// Scratch grants write permission on regular files and directories, and
	// ignores the sticky bit on removal, because writes stay in the upper
	// layer. Read, execute, owner, privileged xattr, and special-file checks
	// remain unchanged, and new files belong to their creator.
	Scratch bool
}

// filesystem implements vfs.FilesystemImpl.
//
// +stateify savable
type filesystem struct {
	vfsfs vfs.Filesystem

	// Immutable options.
	opts FilesystemOptions

	// creds is a copy of the filesystem's creator's credentials, without a
	// Landlock domain, which are used for accesses to the filesystem's
	// layers. creds is immutable.
	creds *auth.Credentials

	// xattrPrefix is the xattr key prefix for overlay metadata
	// ("trusted.overlay." or "user.overlay."). xattrPrefix is immutable.
	xattrPrefix string

	// xattrOpaque is xattrPrefix + "opaque". xattrOpaque is immutable.
	xattrOpaque string

	// createCreds is a cache of credentials that is used for create operations.
	createCredsMu createCredsMutex `state:"nosave"`
	createCreds   map[createCredsKey]*auth.Credentials

	// dirDevMinor is the device minor number used for directories. dirDevMinor
	// is immutable.
	dirDevMinor uint32

	// dirDevMajor is the device major number used for directories. It is
	// immutable.
	dirDevMajor uint32

	// lowerDevMinors maps device numbers from lower layer filesystems to
	// device minor numbers assigned to non-directory files originating from
	// that filesystem. (This remapping is necessary for lower layers because a
	// file on a lower layer, and that same file on an overlay, are
	// distinguishable because they will diverge after copy-up; this isn't true
	// for non-directory files already on the upper layer.) lowerDevMinors is
	// protected by devMu.
	devMu          devRWMutex `state:"nosave"`
	lowerDevMinors map[layerDevNumber]uint32

	// renameMu synchronizes renaming with non-renaming operations in order to
	// ensure consistent lock ordering between dentry.dirMu in different
	// dentries.
	renameMu renameRWMutex `state:"nosave"`

	// ancestryMu additionally protects dentry.parent and dentry.name as
	// required by genericfstree.
	ancestryMu ancestryRWMutex `state:"nosave"`

	// dirInoCache caches overlay-private directory inode numbers by mapped
	// bottommost device numbers and inode number. dirInoCache is protected by
	// dirInoCacheMu.
	dirInoCacheMu dirInoCacheMutex `state:"nosave"`
	dirInoCache   map[layerDevNoAndIno]uint64

	// lastDirIno is the last inode number assigned to a directory. lastDirIno
	// is protected by dirInoCacheMu.
	lastDirIno uint64

	// noxattr is true if overlay metadata xattrs cannot be used on the upper
	// filesystem. It is set at mount time by probing xattr support on the upper
	// layer root, or later by checkSetOpaque() on EOPNOTSUPP. Only RenameAt()
	// uses it: renaming a merge or lower directory, or a pure upper directory
	// that needs an opaque marker (unless noxattrInconclusive), fails with
	// EXDEV so userspace falls back to copy + delete. This mirrors Linux's
	// ofs->noxattr (fs/overlayfs/super.c:ovl_make_workdir()).
	//
	// After mount, noxattr is protected by renameMu.
	noxattr bool

	// noxattrInconclusive is true if noxattr was set only because a userxattr
	// mount's probe on the upper root was denied permission, e.g. because the
	// root is sticky and owned by another user. A pure upper directory that
	// needs an opaque marker then still tries to set it. This is specific to
	// gVisor: Linux probes a work directory it creates itself
	// (fs/overlayfs/super.c:ovl_make_workdir()), so it never sees this.
	//
	// After mount, noxattrInconclusive is protected by renameMu.
	noxattrInconclusive bool

	// MaxFilenameLen is the maximum filename length allowed by the overlayfs.
	maxFilenameLen uint64

	// unused holds the dentries without references. It is protected by
	// unused.mu (leaf lock). See dentry_cache_xplat.go.
	unused dentryCache `state:"nosave"`

	// stackDepth is the 1-based overlay stacking depth of this filesystem,
	// analogous to Linux's super_block.s_stack_depth. stackDepth is immutable.
	stackDepth int

	// landlock maps the layer files that overlay files' Landlock identities
	// follow to the overlay files' Landlock objects. See
	// dentry.LandlockSlot.
	landlock vfs.LandlockKeyMap

	// creatorLandlock is the Landlock domain that the filesystem's creator
	// had when it created the filesystem, or nil if it had none. The
	// filesystem checks it whenever it opens a layer file; see
	// checkLayerAccess. The filesystem holds a reference on creatorLandlock.
	// creatorLandlock is immutable.
	creatorLandlock *vfs.LandlockDomain

	// landlockWorkDir is the filesystem's workdir, reached through the upper
	// layer's private mount, if creatorLandlock is not nil and the filesystem
	// has a workdir. The check of a copy-up's new upper file starts there;
	// see copyUpWriteDir. Linux creates the new file in the "work" directory
	// in the workdir, but that directory may have existed, and been named by
	// Landlock rules, before the filesystem was created. Checks from the
	// workdir get the results that checks from a new "work" directory, which
	// no rule names, would get. The filesystem holds a reference on
	// landlockWorkDir if landlockWorkDir.Ok(). landlockWorkDir is immutable.
	landlockWorkDir vfs.VirtualDentry

	// landlockDetachDeleted is the result of LandlockDetachDeletedOnSave: true
	// if the filesystem of any layer detaches the LandlockObjects of deleted
	// files before a checkpoint. landlockDetachDeleted is immutable.
	landlockDetachDeleted bool

	// restoredDentries holds live dentries decoded during state.Load until
	// CompleteRestore drains it.
	restoredDentries []*dentry `state:"nosave"`
}

func layerStackDepth(vd vfs.VirtualDentry) int {
	if !vd.Ok() {
		return 0
	}
	if ovlFS, ok := vd.Mount().Filesystem().Impl().(*filesystem); ok {
		return ovlFS.stackDepth
	}
	return 0
}

func computeStackDepth(opts FilesystemOptions) int {
	depth := layerStackDepth(opts.UpperRoot)
	for _, lowerRoot := range opts.LowerRoots {
		if d := layerStackDepth(lowerRoot); d > depth {
			depth = d
		}
	}
	return depth + 1
}

// depthIndex returns the index of fs' stacking depth among the per-depth lock
// subclasses. Overlay locks have one lockdep subclass per depth, and
// GetFilesystem limits the depth to linux.FILESYSTEM_MAX_STACK_DEPTH.
func (fs *filesystem) depthIndex() int {
	return fs.stackDepth - 1
}

func (fs *filesystem) renameLockIndex() renamelockNameIndex {
	return renamelockNameIndex(fs.depthIndex())
}

const dirLocksPerDepth = dirLockD2 - dirLockD1

func (d *dentry) dirLockIndex(offset dirlockNameIndex) dirlockNameIndex {
	return dirlockNameIndex(d.fs.depthIndex())*dirLocksPerDepth + offset
}

func (d *dentry) mapsLockIndex() mapslockNameIndex {
	return mapslockNameIndex(d.fs.depthIndex())
}

func (d *dentry) dataLockIndex() datalockNameIndex {
	return datalockNameIndex(d.fs.depthIndex())
}

// +stateify savable
type layerDevNumber struct {
	major uint32
	minor uint32
}

// +stateify savable
type layerDevNoAndIno struct {
	layerDevNumber
	ino uint64
}

// +stateify savable
type createCredsKey struct {
	uid auth.KUID
	gid auth.KGID
}

// GetFilesystem implements vfs.FilesystemType.GetFilesystem.
//
// The filesystem records the Landlock domain of the task in ctx, which creates
// the filesystem, and checks it whenever it opens a layer file. For
// fsconfig(FSCONFIG_CMD_CREATE), creds are those of the task that called
// fsopen(2), which may have had another domain. All other layer operations,
// including the creation of the work directory, use creds without a domain.
func (fstype FilesystemType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	creatorLandlock := vfs.LandlockDomainOf(auth.CredentialsFromContext(ctx))
	creds = creds.WithoutLandlockDomain()
	mopts := vfs.GenericParseMountOptions(opts.Data)
	fsoptsRaw := opts.InternalData
	fsopts, ok := fsoptsRaw.(FilesystemOptions)
	if fsoptsRaw != nil && !ok {
		ctx.Infof("overlay.FilesystemType.GetFilesystem: GetFilesystemOptions.InternalData has type %T, wanted overlay.FilesystemOptions or nil", fsoptsRaw)
		return nil, nil, linuxerr.EINVAL
	}
	vfsroot := vfs.RootFromContext(ctx)
	if vfsroot.Ok() {
		defer vfsroot.DecRef(ctx)
	}

	// Used to resolve relative pathnames in the options below; see resolveStart.
	vfscwd := vfs.WorkingDirectoryFromContext(ctx)
	if vfscwd.Ok() {
		defer vfscwd.DecRef(ctx)
	}

	userXattrVal, userXattr := mopts["userxattr"]
	if userXattr && userXattrVal != "" {
		ctx.Infof("overlay.FilesystemType.GetFilesystem: userxattr option does not take a value but got %q", userXattrVal)
		return nil, nil, linuxerr.EINVAL
	}
	delete(mopts, "userxattr")

	// upperDir is the directory named by the upperdir option, if it is
	// given. The workdir is checked against it.
	var upperDir vfs.VirtualDentry
	defer func() {
		if upperDir.Ok() {
			upperDir.DecRef(ctx)
		}
	}()
	// workDir is the workdir, if creatorLandlock is not nil and the workdir
	// option is given. It is borrowed from the reference that the workdir's
	// lookup takes, which is released when GetFilesystem returns.
	var workDir vfs.VirtualDentry
	// workdirOpt is the workdir option. The work directory is created only
	// after everything else that can fail the creation has been checked.
	var (
		workdirOpt  string
		haveWorkdir bool
	)
	if upperPathname, ok := mopts["upperdir"]; ok {
		if fsopts.UpperRoot.Ok() {
			ctx.Infof("overlay.FilesystemType.GetFilesystem: both upperdir and FilesystemOptions.UpperRoot are specified")
			return nil, nil, linuxerr.EINVAL
		}
		delete(mopts, "upperdir")
		// Linux overlayfs also requires a workdir when upperdir is
		// specified; we don't, so silently ignore this option.
		if workdir, ok := mopts["workdir"]; ok {
			if len(workdir) == 0 {
				ctx.Infof("overlay.FilesystemType.GetFilesystem: workdir must not be empty")
				return nil, nil, linuxerr.EINVAL
			}
			workdirOpt = workdir
			haveWorkdir = true
			delete(mopts, "workdir")
		}
		if len(upperPathname) == 0 {
			ctx.Infof("overlay.FilesystemType.GetFilesystem: upperdir must not be empty")
			return nil, nil, linuxerr.EINVAL
		}
		upperPath := fspath.Parse(upperPathname)
		upperStart, err := resolveStart(vfsroot, vfscwd, upperPath)
		if err != nil {
			ctx.Infof("overlay.FilesystemType.GetFilesystem: upperdir %q is relative, but the mount has no working directory", upperPathname)
			return nil, nil, err
		}
		upperRoot, err := vfsObj.GetDentryAt(ctx, creds, &vfs.PathOperation{
			Root:               vfsroot,
			Start:              upperStart,
			Path:               upperPath,
			FollowFinalSymlink: true,
		}, &vfs.GetDentryOptions{
			CheckSearchable: true,
		})
		if err != nil {
			ctx.Infof("overlay.FilesystemType.GetFilesystem: failed to resolve upperdir %q: %v", upperPathname, err)
			return nil, nil, err
		}
		// Only filesystems that support whiteouts (char 0,0 devices) and overlay
		// xattrs (trusted.overlay.* or user.overlay.*) can be used as overlay
		// upper layers. For mounts created through the mount syscall (not
		// internal), restrict to the types in userMountUpperFSNames.
		upperFSName := upperRoot.Mount().Filesystem().FilesystemType().Name()
		if !opts.InternalMount {
			if !isUserMountUpperFS(upperFSName) {
				upperRoot.DecRef(ctx)
				return nil, nil, linuxerr.EINVAL
			}
		}
		// A read-only image has the name of a writable file system, so the name
		// test cannot reject it. The file system implementation marks it instead.
		if isReadOnlyImage(upperRoot.Mount().Filesystem().Impl()) {
			upperRoot.DecRef(ctx)
			return nil, nil, linuxerr.EROFS
		}
		if upperFSName == "9p" && !userXattr {
			// Neither the gofer nor sentry processes have the capabilities to set
			// trusted xattrs on the host filesystem. Setting `trusted.overlay.*`
			// xattrs requires CAP_SYS_ADMIN in the root user namespace. So enable
			// `userxattr` mount option as a workaround.
			ctx.Infof("overlay.FilesystemType.GetFilesystem: gofer filesystem used as overlay upper layer; enabling userxattr")
			userXattr = true
		}
		upperDir = upperRoot
		privateUpperRoot, err := clonePrivateMount(ctx, vfsObj, creds, upperRoot, false /* forceReadOnly */)
		if err != nil {
			ctx.Infof("overlay.FilesystemType.GetFilesystem: failed to make private bind mount of upperdir %q: %v", upperPathname, err)
			return nil, nil, err
		}
		defer privateUpperRoot.DecRef(ctx)
		fsopts.UpperRoot = privateUpperRoot
	}

	if lowerPathnamesStr, ok := mopts["lowerdir"]; ok {
		if len(fsopts.LowerRoots) != 0 {
			ctx.Infof("overlay.FilesystemType.GetFilesystem: both lowerdir and FilesystemOptions.LowerRoots are specified")
			return nil, nil, linuxerr.EINVAL
		}
		delete(mopts, "lowerdir")
		lowerPathnames := strings.Split(lowerPathnamesStr, ":")
		for _, lowerPathname := range lowerPathnames {
			if len(lowerPathname) == 0 {
				ctx.Infof("overlay.FilesystemType.GetFilesystem: lowerdir must not contain an empty pathname")
				return nil, nil, linuxerr.EINVAL
			}
			lowerPath := fspath.Parse(lowerPathname)
			lowerStart, err := resolveStart(vfsroot, vfscwd, lowerPath)
			if err != nil {
				ctx.Infof("overlay.FilesystemType.GetFilesystem: lowerdir %q is relative, but the mount has no working directory", lowerPathname)
				return nil, nil, err
			}
			lowerRoot, err := vfsObj.GetDentryAt(ctx, creds, &vfs.PathOperation{
				Root:               vfsroot,
				Start:              lowerStart,
				Path:               lowerPath,
				FollowFinalSymlink: true,
			}, &vfs.GetDentryOptions{
				CheckSearchable: true,
			})
			if err != nil {
				ctx.Infof("overlay.FilesystemType.GetFilesystem: failed to resolve lowerdir %q: %v", lowerPathname, err)
				return nil, nil, err
			}
			privateLowerRoot, err := clonePrivateMount(ctx, vfsObj, creds, lowerRoot, true /* forceReadOnly */)
			lowerRoot.DecRef(ctx)
			if err != nil {
				ctx.Infof("overlay.FilesystemType.GetFilesystem: failed to make private bind mount of lowerdir %q: %v", lowerPathname, err)
				return nil, nil, err
			}
			defer privateLowerRoot.DecRef(ctx)
			fsopts.LowerRoots = append(fsopts.LowerRoots, privateLowerRoot)
		}
	}

	if key, val, ok := stripBenignMountOptions(mopts); !ok {
		ctx.Infof("overlay.FilesystemType.GetFilesystem: unsupported option %s=%q", key, val)
		return nil, nil, linuxerr.EINVAL
	}
	if len(mopts) != 0 {
		ctx.Infof("overlay.FilesystemType.GetFilesystem: unused options: %v", mopts)
		return nil, nil, linuxerr.EINVAL
	}

	if len(fsopts.LowerRoots) == 0 {
		ctx.Infof("overlay.FilesystemType.GetFilesystem: at least one lower layer is required")
		return nil, nil, linuxerr.EINVAL
	}
	if len(fsopts.LowerRoots) < 2 && !fsopts.UpperRoot.Ok() {
		ctx.Infof("overlay.FilesystemType.GetFilesystem: at least two lower layers are required when no upper layer is present")
		return nil, nil, linuxerr.EINVAL
	}
	if fsopts.Scratch && !fsopts.UpperRoot.Ok() {
		ctx.Infof("overlay.FilesystemType.GetFilesystem: scratch requires an upper layer")
		return nil, nil, linuxerr.EINVAL
	}
	stackDepth := computeStackDepth(fsopts)
	if stackDepth > linux.FILESYSTEM_MAX_STACK_DEPTH {
		ctx.Infof("overlay.FilesystemType.GetFilesystem: stacking depth %d exceeds maximum %d", stackDepth, linux.FILESYSTEM_MAX_STACK_DEPTH)
		return nil, nil, linuxerr.EINVAL
	}
	const maxLowerLayers = 500 // Linux: fs/overlay/super.c:OVL_MAX_STACK
	if len(fsopts.LowerRoots) > maxLowerLayers {
		ctx.Infof("overlay.FilesystemType.GetFilesystem: %d lower layers specified, maximum %d", len(fsopts.LowerRoots), maxLowerLayers)
		return nil, nil, linuxerr.EINVAL
	}

	if haveWorkdir {
		// Linux creates the "work" directory in `workdir`.
		// Docker calls chown on it and fails if it doesn't
		// exist.
		workdirPath := fspath.Parse(workdirOpt)
		workdirStart, err := resolveStart(vfsroot, vfscwd, workdirPath)
		if err != nil {
			ctx.Infof("overlay.FilesystemType.GetFilesystem: workdir %q is relative, but the mount has no working directory", workdirOpt)
			return nil, nil, err
		}
		wd, err := vfsObj.GetDentryAt(ctx, creds, &vfs.PathOperation{
			Root:               vfsroot,
			Start:              workdirStart,
			Path:               workdirPath,
			FollowFinalSymlink: true,
		}, &vfs.GetDentryOptions{})
		if err != nil {
			ctx.Infof("overlay.FilesystemType.GetFilesystem: failed to resolve workdir %q: %v", workdirOpt, err)
			if creatorLandlock != nil {
				// The overlay checks copy-ups from its workdir.
				return nil, nil, err
			}
		} else {
			defer wd.DecRef(ctx)
			// Linux rejects a workdir that is not a directory.
			stat, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
				Root:  wd,
				Start: wd,
			}, &vfs.StatOptions{
				Mask: linux.STATX_TYPE,
			})
			if err != nil {
				ctx.Infof("overlay.FilesystemType.GetFilesystem: failed to stat workdir %q: %v", workdirOpt, err)
				return nil, nil, err
			}
			if stat.Mode&linux.S_IFMT != linux.S_IFDIR {
				ctx.Infof("overlay.FilesystemType.GetFilesystem: workdir %q is not a directory", workdirOpt)
				return nil, nil, linuxerr.EINVAL
			}
			if creatorLandlock != nil {
				// The overlay reads the workdir's entries to clean it up, which
				// needs LANDLOCK_ACCESS_FS_READ_DIR on it from the creator's
				// domain.
				if err := creatorLandlock.CheckAccessFS(ctx, wd, linux.LANDLOCK_ACCESS_FS_READ_DIR, nil /* deferred */); err != nil {
					ctx.Infof("overlay.FilesystemType.GetFilesystem: workdir %q: %v", workdirOpt, err)
					return nil, nil, err
				}
				// The overlay checks copy-ups from its workdir, which must
				// therefore be separate from the upper layer. Linux rejects
				// a workdir that is not, for every creator; gVisor accepts
				// one from a creator without a Landlock domain, as it did
				// before it checked copy-ups.
				if !workdirIsSeparate(upperDir, wd) {
					ctx.Infof("overlay.FilesystemType.GetFilesystem: workdir %q is not in the upperdir's mount, or overlaps the upperdir", workdirOpt)
					return nil, nil, linuxerr.EINVAL
				}
				workDir = wd
			}
			if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{
				Root:  vfsroot,
				Start: wd,
				Path:  fspath.Parse("work"),
			}, &vfs.MkdirOptions{
				Mode: linux.ModeUserAll,
			}); err != nil && !linuxerr.Equals(linuxerr.EEXIST, err) {
				ctx.Infof("overlay.FilesystemType.GetFilesystem: failed to create %s/work: %v", workdirOpt, err)
				if creatorLandlock != nil {
					// Rules on the workdir would otherwise apply to
					// copy-ups, which need the work directory. Linux makes
					// such an overlay read-only instead.
					return nil, nil, err
				}
			}
		}
	}

	// Allocate dirDevMinor. lowerDevMinors are allocated dynamically.
	dirDevMajor, dirDevMinor, err := fsopts.dirDevice(vfsObj)
	if err != nil {
		return nil, nil, err
	}

	// Take extra references held by the filesystem.
	if fsopts.UpperRoot.Ok() {
		fsopts.UpperRoot.IncRef()
	}
	for _, lowerRoot := range fsopts.LowerRoots {
		lowerRoot.IncRef()
	}

	// Use "user.overlay.*" xattrs instead of "trusted.overlay.*" when
	// userxattr is explicitly set, matching Linux behavior.
	// See fs/overlayfs/params.c:ovl_parse_param().
	xattrPrefix := linux.XATTR_TRUSTED_PREFIX + "overlay."
	if userXattr {
		xattrPrefix = linux.XATTR_USER_PREFIX + "overlay."
	}

	fs := &filesystem{
		opts:            fsopts,
		creds:           creds.Fork(),
		xattrPrefix:     xattrPrefix,
		xattrOpaque:     xattrPrefix + "opaque",
		dirDevMajor:     dirDevMajor,
		dirDevMinor:     dirDevMinor,
		lowerDevMinors:  make(map[layerDevNumber]uint32),
		dirInoCache:     make(map[layerDevNoAndIno]uint64),
		maxFilenameLen:  linux.NAME_MAX,
		stackDepth:      stackDepth,
		creatorLandlock: creatorLandlock,
	}
	if fsopts.UpperRoot.Ok() {
		fs.landlockDetachDeleted = layerDetachesDeleted(fsopts.UpperRoot)
	}
	for _, lowerRoot := range fsopts.LowerRoots {
		fs.landlockDetachDeleted = fs.landlockDetachDeleted || layerDetachesDeleted(lowerRoot)
	}
	if creatorLandlock != nil {
		creatorLandlock.IncRef()
		// workdirIsSeparate ensured that workDir is in upperDir's mount, so
		// it is in the upper layer's filesystem.
		if workDir.Ok() {
			fs.landlockWorkDir = vfs.MakeVirtualDentry(fsopts.UpperRoot.Mount(), workDir.Dentry())
			fs.landlockWorkDir.IncRef()
		}
	}
	fs.vfsfs.Init(vfsObj, &fstype, fs)

	// Configure max filename length. Similar to what Linux does in
	// fs/overlayfs/super.c:ovl_fill_super() -> ... -> ovl_check_namelen().
	if fsopts.UpperRoot.Ok() {
		if err := fs.updateMaxNameLen(ctx, creds, vfsObj, fs.opts.UpperRoot); err != nil {
			ctx.Debugf("overlay.FilesystemType.GetFilesystem: failed to StatFSAt on upper layer root: %v", err)
		}
	}
	for _, lowerRoot := range fsopts.LowerRoots {
		if err := fs.updateMaxNameLen(ctx, creds, vfsObj, lowerRoot); err != nil {
			ctx.Debugf("overlay.FilesystemType.GetFilesystem: failed to StatFSAt on lower layer root: %v", err)
		}
	}

	// Probe (trusted|user).overlay.* xattr support on the upper layer.
	// Similar to what Linux does in fs/overlayfs/super.c:ovl_make_workdir().
	if fsopts.UpperRoot.Ok() {
		err := vfsObj.SetXattrAt(ctx, creds, &vfs.PathOperation{
			Root:  fsopts.UpperRoot,
			Start: fsopts.UpperRoot,
		}, &vfs.SetXattrOptions{
			Name:  fs.xattrOpaque,
			Value: "0",
			Flags: linux.XATTR_CREATE,
		})
		if linuxerr.Equals(linuxerr.EEXIST, err) {
			// The upper layer root already has an opaque marker, so xattrs are
			// supported. Leave the existing marker in place.
		} else if err != nil {
			ctx.Debugf("overlay.FilesystemType.GetFilesystem: failed to set xattr on upper layer root: %v", err)
			fs.noxattr = true
			if userXattr && (linuxerr.Equals(linuxerr.EPERM, err) || linuxerr.Equals(linuxerr.EACCES, err)) {
				fs.noxattrInconclusive = true
			}
			if linuxerr.Equals(linuxerr.EPERM, err) && !userXattr {
				ctx.Infof("overlay.FilesystemType.GetFilesystem: try mounting with 'userxattr' option")
			}
		} else {
			_ = vfsObj.RemoveXattrAt(ctx, creds, &vfs.PathOperation{
				Root:  fsopts.UpperRoot,
				Start: fsopts.UpperRoot,
			}, fs.xattrOpaque)
		}
	}

	// Construct the root dentry.
	root := fs.newDentry()
	root.refs = atomicbitops.FromInt64(1)
	if fs.opts.UpperRoot.Ok() {
		fs.opts.UpperRoot.IncRef()
		root.copiedUp = atomicbitops.FromUint32(1)
		root.upperVD = fs.opts.UpperRoot
	}
	for _, lowerRoot := range fs.opts.LowerRoots {
		lowerRoot.IncRef()
		root.lowerVDs = append(root.lowerVDs, lowerRoot)
	}
	rootTopVD := root.topLayer()
	rootCleanup := cleanup.Make(func() {
		root.DecRef(ctx)
		fs.vfsfs.DecRef(ctx)
	})
	defer rootCleanup.Clean()
	// Get metadata from the topmost layer. See fs.lookupLocked().
	const rootStatMask = linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_INO
	rootPop := &vfs.PathOperation{
		Root:  rootTopVD,
		Start: rootTopVD,
	}
	rootStat, err := vfsObj.StatAt(ctx, creds, rootPop, &vfs.StatOptions{
		Mask: rootStatMask,
	})
	if err != nil {
		return nil, nil, err
	}
	rootACL, err := vfsObj.GetPosixACLAt(ctx, creds, rootPop, vfs.AccessACL)
	if err != nil {
		return nil, nil, err
	}
	rootDefaultACL, err := vfsObj.GetPosixACLAt(ctx, creds, rootPop, vfs.DefaultACL)
	if err != nil {
		return nil, nil, err
	}
	if rootStat.Mask&rootStatMask != rootStatMask {
		return nil, nil, linuxerr.EREMOTE
	}
	if isWhiteout(&rootStat) {
		ctx.Infof("overlay.FilesystemType.GetFilesystem: filesystem root is a whiteout")
		return nil, nil, linuxerr.EINVAL
	}
	root.mode = atomicbitops.FromUint32(uint32(rootStat.Mode))
	root.accessACL.Store(rootACL)
	root.defaultACL.Store(rootDefaultACL)
	root.uid = atomicbitops.FromUint32(rootStat.UID)
	root.gid = atomicbitops.FromUint32(rootStat.GID)
	if rootStat.Mode&linux.S_IFMT == linux.S_IFDIR {
		root.devMajor = atomicbitops.FromUint32(fs.dirDevMajor)
		root.devMinor = atomicbitops.FromUint32(fs.dirDevMinor)
		// For root dir, it is okay to use top most level's stat to compute inode
		// number because we don't allow copy ups on root dentries.
		orig := layerDevNoAndIno{
			layerDevNumber: layerDevNumber{rootStat.DevMajor, rootStat.DevMinor},
			ino:            rootStat.Ino,
		}
		root.ino.Store(fs.newDirIno(orig))
		root.dirInoHash = orig
	} else if !root.upperVD.Ok() {
		root.devMajor = atomicbitops.FromUint32(linux.UNNAMED_MAJOR)
		rootDevMinor, err := fs.getLowerDevMinor(rootStat.DevMajor, rootStat.DevMinor)
		if err != nil {
			ctx.Infof("overlay.FilesystemType.GetFilesystem: failed to get device number for root: %v", err)
			return nil, nil, err
		}
		root.devMinor = atomicbitops.FromUint32(rootDevMinor)
		root.ino.Store(rootStat.Ino)
	} else {
		root.devMajor = atomicbitops.FromUint32(rootStat.DevMajor)
		root.devMinor = atomicbitops.FromUint32(rootStat.DevMinor)
		root.ino.Store(rootStat.Ino)
	}

	rootCleanup.Release()
	return &fs.vfsfs, &root.vfsd, nil
}

// resolveStart returns the VirtualDentry that path should be resolved from.
// Linux resolves relative pathnames in overlayfs mount options against the
// working directory of the mounting process. Mounts that do not originate from
// a task have no working directory, in which case relative pathnames are
// rejected rather than silently resolved against the root.
//
// Preconditions: No reference is taken on the returned VirtualDentry, so the
// caller must keep vfsroot and vfscwd alive for as long as it uses the result.
func resolveStart(vfsroot, vfscwd vfs.VirtualDentry, path fspath.Path) (vfs.VirtualDentry, error) {
	if path.Absolute {
		return vfsroot, nil
	}
	if !vfscwd.Ok() {
		return vfs.VirtualDentry{}, linuxerr.EINVAL
	}
	return vfscwd, nil
}

// workdirIsSeparate returns true if the workdir wd is in the same mount as
// the upper layer directory upper, and neither is wd, an ancestor of wd, or a
// descendant of wd. Linux fails the creation of an overlay with EINVAL
// otherwise.
//
// Preconditions: The caller holds references on upper and wd.
func workdirIsSeparate(upper, wd vfs.VirtualDentry) bool {
	if !upper.Ok() || wd.Mount() != upper.Mount() {
		return false
	}
	impl := wd.Mount().Filesystem().Impl()
	return !impl.IsDescendant(wd, upper) && !impl.IsDescendant(upper, wd)
}

// clonePrivateMount creates a non-recursive bind mount rooted at vd, not
// associated with any MountNamespace, and returns the root of the new mount.
// (This is required to ensure that each layer of an overlay comprises only a
// single mount, and therefore can't cross into e.g. the overlay filesystem
// itself, risking lock recursion.) A reference is held on the returned
// VirtualDentry.
func clonePrivateMount(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, vd vfs.VirtualDentry, forceReadOnly bool) (vfs.VirtualDentry, error) {
	if err := vfsObj.CheckClonePrivateMount(ctx, creds, vd); err != nil {
		return vfs.VirtualDentry{}, err
	}
	oldmnt := vd.Mount()
	opts := oldmnt.Options()
	if forceReadOnly {
		opts.ReadOnly = true
	}
	newmnt := vfsObj.NewDisconnectedMount(oldmnt.Filesystem(), vd.Dentry(), &opts)
	// Take a reference on the dentry which will be owned by the returned
	// VirtualDentry.
	d := vd.Dentry()
	d.IncRef()
	return vfs.MakeVirtualDentry(newmnt, d), nil
}

// Release implements vfs.FilesystemImpl.Release.
func (fs *filesystem) Release(ctx context.Context) {
	fs.evictUnusedDentries(ctx)
	vfsObj := fs.vfsfs.VirtualFilesystem()
	if fs.dirDevMajor == linux.UNNAMED_MAJOR {
		vfsObj.PutAnonBlockDevMinor(fs.dirDevMinor)
	}
	for _, lowerDevMinor := range fs.lowerDevMinors {
		vfsObj.PutAnonBlockDevMinor(lowerDevMinor)
	}
	if fs.opts.UpperRoot.Ok() {
		fs.opts.UpperRoot.DecRef(ctx)
	}
	for _, lowerRoot := range fs.opts.LowerRoots {
		lowerRoot.DecRef(ctx)
	}
	if fs.landlockWorkDir.Ok() {
		fs.landlockWorkDir.DecRef(ctx)
	}
	fs.creatorLandlock.DecRef(ctx)
}

// updateMaxNameLen is analogous to fs/overlayfs/super.c:ovl_check_namelen().
func (fs *filesystem) updateMaxNameLen(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, vd vfs.VirtualDentry) error {
	statfs, err := vfsObj.StatFSAt(ctx, creds, &vfs.PathOperation{
		Root:  vd,
		Start: vd,
	})
	if err != nil {
		return err
	}
	if statfs.NameLength > fs.maxFilenameLen {
		fs.maxFilenameLen = statfs.NameLength
	}
	return nil
}

func (fs *filesystem) statFS(ctx context.Context) (linux.Statfs, error) {
	// Always statfs the root of the topmost layer. Compare Linux's
	// fs/overlayfs/super.c:ovl_statfs().
	var rootVD vfs.VirtualDentry
	if fs.opts.UpperRoot.Ok() {
		rootVD = fs.opts.UpperRoot
	} else {
		rootVD = fs.opts.LowerRoots[0]
	}
	fsstat, err := fs.vfsfs.VirtualFilesystem().StatFSAt(ctx, fs.creds, &vfs.PathOperation{
		Root:  rootVD,
		Start: rootVD,
	})
	if err != nil {
		return linux.Statfs{}, err
	}
	fsstat.Type = linux.OVERLAYFS_SUPER_MAGIC
	return fsstat, nil
}

func (fs *filesystem) newDirIno(orig layerDevNoAndIno) uint64 {
	fs.dirInoCacheMu.Lock()
	defer fs.dirInoCacheMu.Unlock()
	if ino, ok := fs.dirInoCache[orig]; ok {
		return ino
	}
	fs.lastDirIno++
	newIno := fs.lastDirIno
	fs.dirInoCache[orig] = newIno
	return newIno
}

func (fs *filesystem) releaseDirIno(orig layerDevNoAndIno) {
	fs.dirInoCacheMu.Lock()
	defer fs.dirInoCacheMu.Unlock()
	delete(fs.dirInoCache, orig)
}

func (fs *filesystem) getLowerDevMinor(layerMajor, layerMinor uint32) (uint32, error) {
	orig := layerDevNumber{layerMajor, layerMinor}
	fs.devMu.RLock()
	if minor, ok := fs.lowerDevMinors[orig]; ok {
		fs.devMu.RUnlock()
		return minor, nil
	}
	fs.devMu.RUnlock()
	fs.devMu.Lock()
	defer fs.devMu.Unlock()
	if minor, ok := fs.lowerDevMinors[orig]; ok {
		return minor, nil
	}
	minor, err := fs.vfsfs.VirtualFilesystem().GetAnonBlockDevMinor()
	if err != nil {
		return 0, err
	}
	fs.lowerDevMinors[orig] = minor
	return minor, nil
}

// TarUpperLayer implements vfs.TarSerializer.TarUpperLayer.
func (fs *filesystem) TarUpperLayer(ctx context.Context, outFD *os.File) error {
	upperFS := fs.opts.UpperRoot.Mount().Filesystem()
	ts, ok := upperFS.Impl().(vfs.TarSerializer)
	if !ok {
		return fmt.Errorf("upper layer is of type %q, which does not implement vfs.TarSerializer", upperFS.FilesystemType().Name())
	}
	return ts.TarUpperLayer(ctx, outFD)
}

// dentry implements vfs.DentryImpl.
//
// +stateify savable
type dentry struct {
	memmap.MappableNoHugepages

	vfsd vfs.Dentry

	refs atomicbitops.Int64

	// fs is the owning filesystem. fs is immutable.
	fs *filesystem

	// mode, uid, gid, accessACL, and defaultACL are the file mode, owner,
	// group, and POSIX ACLs of the file in the topmost layer (and
	// therefore the overlay file as well), and are used for permission checks
	// on this dentry. These fields are protected by copyMu.
	mode       atomicbitops.Uint32
	accessACL  atomic.Pointer[vfs.PosixACL] `state:".(*vfs.PosixACL)"`
	defaultACL atomic.Pointer[vfs.PosixACL] `state:".(*vfs.PosixACL)"`
	uid        atomicbitops.Uint32
	gid        atomicbitops.Uint32

	// copiedUp is 1 if this dentry has been copied-up (i.e. upperVD.Ok()) and
	// 0 otherwise.
	copiedUp atomicbitops.Uint32

	// parent is the dentry corresponding to this dentry's parent directory.
	// name is this dentry's name in parent. If this dentry is a filesystem
	// root, parent is nil and name is the empty string. parent and name are
	// protected by fs.renameMu.
	parent atomic.Pointer[dentry] `state:".(*dentry)"`
	name   string

	// If this dentry represents a directory, children maps the names of
	// children for which dentries have been instantiated to those dentries,
	// and dirents (if not nil) is a cache of dirents as returned by
	// directoryFDs representing this directory. direntsCopiedUp is true if
	// dirents was read after this dentry was copied up. children, dirents,
	// and direntsCopiedUp are protected by dirMu.
	dirMu           dirRWMutex `state:"nosave"`
	children        map[string]*dentry
	dirents         []vfs.Dirent `state:"nosave"`
	direntsCopiedUp bool         `state:"nosave"`

	// upperVD and lowerVDs are the files from the overlay filesystem's layers
	// that comprise the file on the overlay filesystem.
	//
	// If !upperVD.Ok(), it can transition to a valid vfs.VirtualDentry (i.e.
	// be copied up) with copyMu locked for writing; otherwise, it is
	// immutable. lowerVDs is always immutable.
	copyMu   sync.RWMutex `state:"nosave"`
	upperVD  vfs.VirtualDentry
	lowerVDs []vfs.VirtualDentry

	// inlineLowerVDs backs lowerVDs in the common case where len(lowerVDs) <=
	// len(inlineLowerVDs).
	inlineLowerVDs [1]vfs.VirtualDentry

	// devMajor, devMinor, and ino are the device major/minor and inode numbers
	// used by this dentry. These fields are protected by copyMu.
	devMajor atomicbitops.Uint32
	devMinor atomicbitops.Uint32
	ino      atomicbitops.Uint64

	// If this dentry represents a regular file, then:
	//
	//	- mapsMu is used to synchronize between copy-up and memmap.Mappable
	//		methods on dentry preceding mm.MemoryManager.activeMu in the lock order.
	//
	//	- dataMu is used to synchronize between copy-up and
	//		dentry.(memmap.Mappable).Translate.
	//
	//	- lowerMappings tracks memory mappings of the file. lowerMappings is
	//		used to invalidate mappings of the lower layer when the file is copied
	//		up to ensure that they remain coherent with subsequent writes to the
	//		file. (Note that, as of this writing, Linux overlayfs does not do this;
	//		this feature is a gVisor extension.) lowerMappings is protected by
	//		mapsMu.
	//
	//	- If this dentry is copied-up, then wrappedMappable is the Mappable
	//		obtained from a call to the current top layer's
	//		FileDescription.ConfigureMMap(). Once wrappedMappable becomes non-nil
	//		(from a call to regularFileFD.ensureMappable()), it cannot become nil.
	//		wrappedMappable is protected by mapsMu and dataMu.
	//
	//	- isMappable is non-zero iff wrappedMappable is non-nil. isMappable is
	//		accessed using atomic memory operations.
	//
	//	- wrappedMappable is protected by mapsMu and dataMu. In addition,
	//	  it has to be immutable if copyMu is taken for write.
	//        copyUpMaybeSyntheticMountpointLocked relies on this behavior.
	mapsMu          mapsMutex `state:"nosave"`
	lowerMappings   memmap.MappingSet
	dataMu          dataRWMutex `state:"nosave"`
	wrappedMappable memmap.Mappable
	isMappable      atomicbitops.Uint32

	locks vfs.FileLocks

	// writeCount tracks write access to the file represented by this dentry,
	// and is used to prevent a file from being written while it is being
	// executed. See vfs.WriteCount.
	//
	// Note that, as with watches below, hard links to the same file do not
	// share a writeCount, because this overlay implementation has no inode
	// structures.
	writeCount vfs.WriteCount

	// watches is the set of inotify watches on the file represented by this dentry.
	//
	// Note that hard links to the same file will not share the same set of
	// watches, due to the fact that we do not have inode structures in this
	// overlay implementation.
	watches vfs.Watches

	// dirInoHash is the entry hash in fs.dirInoCache. This is only set for
	// directories.
	dirInoHash layerDevNoAndIno

	// unusedEntry links d into fs.unused. It is protected by fs.unused.mu.
	unusedEntry dentryCacheEntry `state:"nosave"`

	// lowerStat caches immutable lower-layer stat fields for non-directory
	// files on immutable read-only lower filesystems (such as EROFS). Written
	// once in lookupLocked before publication and read only while !isCopiedUp().
	lowerStat    linux.Statx `state:"nosave"`
	hasLowerStat bool        `state:"nosave"`

	// landlockLinked is true if, when the dentry was looked up, its topmost
	// layer file was a lower non-directory with more than one link in an
	// overlay with an upper layer. Copy-up breaks such links, so each name of
	// the file is a file of its own to Landlock. landlockLinked is immutable.
	landlockLinked bool

	// landlockLower and landlockUpper cache the slots that LandlockSlot
	// returns before and after copy-up. They are computed on first use, so
	// that lookups of files that no Landlock check visits cost nothing extra.
	landlockLower atomic.Pointer[vfs.LandlockKeySlot] `state:"nosave"`
	landlockUpper atomic.Pointer[vfs.LandlockKeySlot] `state:"nosave"`
}

// newDentry creates a new dentry. The dentry initially has no references; it
// is the caller's responsibility to set the dentry's reference count and/or
// call dentry.destroy() as appropriate. The dentry is initially invalid in
// that it contains no layers; the caller is responsible for setting them.
func (fs *filesystem) newDentry() *dentry {
	d := &dentry{
		fs: fs,
	}
	d.lowerVDs = d.inlineLowerVDs[:0]
	d.vfsd.Init(d)
	refs.Register(d)
	return d
}

// IncRef implements vfs.DentryImpl.IncRef.
func (d *dentry) IncRef() {
	// d.refs may be 0 if d.fs.renameMu is locked, which serializes against
	// d.checkDropLocked().
	r := d.refs.Add(1)
	if d.LogRefs() {
		refs.LogIncRef(d, r)
	}
	if r <= 0 {
		panic(fmt.Sprintf("Incrementing negative count %d on overlay.dentry", r))
	}
}

// TryIncRef implements vfs.DentryImpl.TryIncRef.
func (d *dentry) TryIncRef() bool {
	for {
		r := d.refs.Load()
		if r <= 0 {
			return false
		}
		if d.refs.CompareAndSwap(r, r+1) {
			if d.LogRefs() {
				refs.LogTryIncRef(d, r+1)
			}
			return true
		}
	}
}

// DecRef implements vfs.DentryImpl.DecRef.
func (d *dentry) DecRef(ctx context.Context) {
	r := d.refs.Add(-1)
	if d.LogRefs() {
		refs.LogDecRef(d, r)
	}
	if r == 0 {
		if d.fs.tryCacheUnused(d) {
			return
		}
		idx := d.fs.renameLockIndex()
		d.fs.renameMu.NestedLock(idx)
		d.checkDropLocked(ctx)
		d.fs.renameMu.NestedUnlock(idx)
	} else if r < 0 {
		panic("overlay.dentry.DecRef() called without holding a reference")
	}
}

func (d *dentry) decRefLocked(ctx context.Context) {
	r := d.refs.Add(-1)
	if d.LogRefs() {
		refs.LogDecRef(d, r)
	}
	if r == 0 {
		d.checkDropLocked(ctx)
	} else if r < 0 {
		panic("overlay.dentry.decRefLocked() called without holding a reference")
	}
}

// checkDropLocked should be called after d's reference count becomes 0 or it
// becomes deleted.
//
// Preconditions: d.fs.renameMu must be locked for writing.
func (d *dentry) checkDropLocked(ctx context.Context) {
	// Dentries with a positive reference count must be retained. (The only way
	// to obtain a reference on a dentry with zero references is via path
	// resolution, which requires renameMu, so if d.refs is zero then it will
	// remain zero while we hold renameMu for writing.) Dentries with a
	// negative reference count have already been destroyed.
	if d.refs.Load() != 0 {
		return
	}

	// Make sure that we do not lose watches on dentries that have not been
	// deleted. Note that overlayfs never calls VFS.InvalidateDentry(), so
	// d.vfsd.IsDead() indicates that d was deleted.
	if !d.vfsd.IsDead() && d.watches.Size() > 0 {
		d.fs.unused.remove(d)
		return
	}

	// Refs is still zero; keep it for a later lookup, or destroy it.
	d.fs.cacheOrDestroyLocked(ctx, d)
}

// destroyLocked destroys the dentry.
//
// Preconditions:
//   - d.fs.renameMu must be locked for writing.
//   - d.refs == 0.
func (d *dentry) destroyLocked(ctx context.Context) {
	// Transition d.refs to -1 and unlink from fs.unused atomically under
	// fs.unused.mu so a concurrent tryCacheUnused cannot re-insert d after it
	// has been marked destroyed.
	d.fs.unused.mu.Lock()
	switch d.refs.Load() {
	case 0:
		// Mark the dentry destroyed.
		d.refs.Store(-1)
	case -1:
		d.fs.unused.mu.Unlock()
		panic("overlay.dentry.destroyLocked() called on already destroyed dentry")
	default:
		d.fs.unused.mu.Unlock()
		panic("overlay.dentry.destroyLocked() called with references on the dentry")
	}
	d.fs.unused.removeLocked(d)
	d.fs.unused.mu.Unlock()

	if d.upperVD.Ok() {
		d.upperVD.DecRef(ctx)
	}
	for _, lowerVD := range d.lowerVDs {
		lowerVD.DecRef(ctx)
	}

	d.watches.HandleDeletion(ctx)

	if parent := d.parent.Load(); parent != nil {
		dirIdx := parent.dirLockIndex(dirLockD1)
		parent.dirMu.NestedLock(dirIdx)
		if !d.vfsd.IsDead() {
			delete(parent.children, d.name)
		}
		parent.dirMu.NestedUnlock(dirIdx)
		// Drop the reference held by d on its parent without recursively
		// locking d.fs.renameMu.
		parent.decRefLocked(ctx)
	}
	refs.Unregister(d)
}

// RefType implements refs.CheckedObject.Type.
func (d *dentry) RefType() string {
	return "overlay.dentry"
}

// LeakMessage implements refs.CheckedObject.LeakMessage.
func (d *dentry) LeakMessage() string {
	return fmt.Sprintf("[overlay.dentry %p] reference count of %d instead of -1", d, d.refs.Load())
}

// LogRefs implements refs.CheckedObject.LogRefs.
//
// This should only be set to true for debugging purposes, as it can generate an
// extremely large amount of output and drastically degrade performance.
func (d *dentry) LogRefs() bool {
	return false
}

// InotifyWithParent implements vfs.DentryImpl.InotifyWithParent.
func (d *dentry) InotifyWithParent(ctx context.Context, events uint32, cookie uint32, et vfs.EventType) {
	if d.isDir() {
		events |= linux.IN_ISDIR
	}

	// overlayfs never calls VFS.InvalidateDentry(), so d.vfsd.IsDead() indicates
	// that d was deleted.
	deleted := d.vfsd.IsDead()

	d.fs.ancestryMu.RLock()
	// The ordering below is important, Linux always notifies the parent first.
	if parent := d.parent.Load(); parent != nil {
		parent.watches.Notify(ctx, d.name, events, cookie, et, deleted)
	}
	d.watches.Notify(ctx, "", events, cookie, et, deleted)
	d.fs.ancestryMu.RUnlock()
}

// Watches implements vfs.DentryImpl.Watches.
func (d *dentry) Watches() *vfs.Watches {
	return &d.watches
}

// LandlockSlot implements vfs.DentryImpl.LandlockSlot.
//
// The file's Landlock identity follows its topmost layer file: the topmost
// lower file before copy-up, and the upper file after it. Copy-up carries the
// identity over. For example, a rule added through a lower file still applies
// after the file is copied up, and to hard links later made to the upper file
// through the overlay.
func (d *dentry) LandlockSlot() vfs.LandlockSlot {
	if d.isCopiedUp() {
		// Copy-up sets d.upperVD before it marks d copied up.
		return d.cachedLandlockSlot(&d.landlockUpper, d.upperVD, false /* byName */)
	}
	return d.cachedLandlockSlot(&d.landlockLower, d.lowerVDs[0], d.landlockLinked)
}

// cachedLandlockSlot returns the slot in *cache, computing it from layer and
// byName (see landlockSlot) on first use. It returns nil if Landlock rules
// cannot name layer's file.
func (d *dentry) cachedLandlockSlot(cache *atomic.Pointer[vfs.LandlockKeySlot], layer vfs.VirtualDentry, byName bool) vfs.LandlockSlot {
	if s := cache.Load(); s != nil {
		return s
	}
	s := d.fs.landlockSlot(layer, byName)
	if s == nil {
		return nil
	}
	// Concurrent callers compute equal slots, so either store may win.
	cache.Store(s)
	return s
}

// landlockSlot returns the slot under which fs finds the Landlock object of
// an overlay file whose topmost layer file is layer, or nil if Landlock rules
// cannot name layer's file.
//
// On layers that identify files by inode (tmpfs, gofer and erofs), the key is
// the layer file's own LandlockSlot, so that hard links on the layer are one
// file, unless byName is true. Otherwise the key is the layer dentry, so that
// each name is a file of its own; this is the case on overlays and synthetic
// filesystems. Either key stays unique while the overlay dentry holds a
// reference on the layer dentry, which it does as long as its object does.
func (fs *filesystem) landlockSlot(layer vfs.VirtualDentry, byName bool) *vfs.LandlockKeySlot {
	layerSlot := layer.Dentry().Impl().LandlockSlot()
	if layerSlot == nil {
		return nil
	}
	var key any = layer.Dentry()
	if !byName && layerIdentifiesFilesByInode(layer) {
		key = layerSlot
	}
	slot := fs.landlock.Slot(key)
	return &slot
}

// layerIdentifiesFilesByInode returns true if layer's filesystem gives all
// names of a file one Landlock identity.
func layerIdentifiesFilesByInode(layer vfs.VirtualDentry) bool {
	return isInodeIdentifiedLayerFS(layer.Mount().Filesystem().FilesystemType().Name())
}

// layerDetachesDeleted returns true if the filesystem of layer detaches the
// LandlockObjects of deleted files before a checkpoint; see
// vfs.LandlockDetachingFilesystemImpl.
func layerDetachesDeleted(layer vfs.VirtualDentry) bool {
	ext, ok := layer.Mount().Filesystem().Impl().(vfs.LandlockDetachingFilesystemImpl)
	return ok && ext.LandlockDetachDeletedOnSave()
}

// layerFileDeletedOnSave returns true if the file at layer counts as deleted
// when its filesystem saves it; see
// vfs.LandlockDetachingFilesystemImpl.LandlockFileDeletedOnSave.
func layerFileDeletedOnSave(layer vfs.VirtualDentry) bool {
	if !layer.Ok() {
		return false
	}
	ext, ok := layer.Mount().Filesystem().Impl().(vfs.LandlockDetachingFilesystemImpl)
	return ok && ext.LandlockDetachDeletedOnSave() && ext.LandlockFileDeletedOnSave(layer.Dentry())
}

// checkLayerAccess returns nil if fs.creatorLandlock allows the filesystem
// rights in accessFS on the layer file at vd, and EACCES otherwise. A nil
// fs.creatorLandlock allows all access. fs makes this check whenever it opens
// a layer file, whichever task causes the open, so that the layers give a
// task no access that its domain denies. For example, an overlay created by a
// task whose domain denies LANDLOCK_ACCESS_FS_READ_FILE on the lower layer
// cannot open a lower file to read it, for any task.
//
// The ancestor walk starts at vd and ends at the root of vd's layer, since a
// layer's private mount has no parent mount. So rules on ancestors of a layer
// directory do not apply, and the walk takes no references, which lets
// callers hold fs's locks.
//
// Preconditions: vd is a file reached through one of fs's layers. The caller
// holds a reference on vd.
func (fs *filesystem) checkLayerAccess(ctx context.Context, vd vfs.VirtualDentry, accessFS uint64) error {
	return fs.creatorLandlock.CheckAccessFS(ctx, vd, accessFS, nil /* deferred */)
}

// checkLayerOpen is checkLayerAccess for an open with opts of the regular
// layer file at vd. The open needs the rights of vfs.LandlockDomain.CheckOpenAccessFS;
// for example, O_RDWR needs LANDLOCK_ACCESS_FS_READ_FILE and
// LANDLOCK_ACCESS_FS_WRITE_FILE.
//
// Preconditions: As for checkLayerAccess.
func (fs *filesystem) checkLayerOpen(ctx context.Context, vd vfs.VirtualDentry, opts *vfs.OpenOptions) error {
	return fs.creatorLandlock.CheckOpenAccessFS(ctx, vd, false /* isDir */, opts, nil /* deferred */)
}

// copyUpWriteDir returns the directory from which the check of a copy-up's
// new upper file in the copied-up directory parent starts: fs.landlockWorkDir
// if fs has one, since Linux creates the new file in the work directory and
// moves it into place, and parent's upper layer directory otherwise.
//
// Preconditions: parent has been copied up.
func (fs *filesystem) copyUpWriteDir(parent *dentry) vfs.VirtualDentry {
	if fs.landlockWorkDir.Ok() {
		return fs.landlockWorkDir
	}
	return parent.upperVD
}

// contextID is this package's type for context.Context.Value keys.
type contextID int

const (
	// CtxDropList is a Context.Value key for a **[]*dentry. While fs.renameMu
	// is held, inotify notifications are sent with this key set so that
	// OnZeroWatches appends dentries to the list instead of locking
	// fs.renameMu itself; the caller drops them once it unlocks.
	CtxDropList contextID = iota
)

// withDropList returns ctx with CtxDropList set to ds.
//
// Preconditions: fs.renameMu must be locked.
func withDropList(ctx context.Context, ds **[]*dentry) context.Context {
	return context.WithValue(ctx, CtxDropList, ds)
}

// OnZeroWatches implements vfs.DentryImpl.OnZeroWatches.
func (d *dentry) OnZeroWatches(ctx context.Context) {
	if d.refs.Load() != 0 {
		return
	}
	if ds, ok := ctx.Value(CtxDropList).(**[]*dentry); ok {
		*ds = appendDentry(*ds, d)
		return
	}
	idx := d.fs.renameLockIndex()
	d.fs.renameMu.NestedLock(idx)
	d.checkDropLocked(ctx)
	d.fs.renameMu.NestedUnlock(idx)
}

// iterLayers invokes yield on each layer comprising d, from top to bottom. If
// any call to yield returns false, iterLayer stops iteration.
func (d *dentry) iterLayers(yield func(vd vfs.VirtualDentry, isUpper bool) bool) {
	if d.isCopiedUp() {
		if !yield(d.upperVD, true) {
			return
		}
	}
	for _, lowerVD := range d.lowerVDs {
		if !yield(lowerVD, false) {
			return
		}
	}
}

func (d *dentry) topLayerInfo() (vd vfs.VirtualDentry, isUpper bool) {
	if d.isCopiedUp() {
		return d.upperVD, true
	}
	return d.lowerVDs[0], false
}

func (d *dentry) topLayer() vfs.VirtualDentry {
	vd, _ := d.topLayerInfo()
	return vd
}

func (d *dentry) topLookupLayer() lookupLayer {
	// copyMu may not be held, so read the atomic copied-up flag rather than upperVD.
	if d.isCopiedUp() {
		return lookupLayerUpper
	}
	return lookupLayerLower
}

// WriteCount implements vfs.WriteCounter.WriteCount.
func (d *dentry) WriteCount() *vfs.WriteCount {
	return &d.writeCount
}

func (d *dentry) checkPermissions(creds *auth.Credentials, ats vfs.AccessTypes) error {
	if ats = d.scratchFilterAccess(ats); ats == 0 {
		return nil
	}
	return vfs.GenericCheckPermissions(creds, ats, linux.FileMode(d.mode.Load()), d.accessACL.Load(), auth.KUID(d.uid.Load()), auth.KGID(d.gid.Load()))
}

func (d *dentry) checkXattrPermissions(creds *auth.Credentials, name string, ats vfs.AccessTypes) error {
	mode := linux.FileMode(d.mode.Load())
	kuid := auth.KUID(d.uid.Load())
	kgid := auth.KGID(d.gid.Load())
	// Linux only skips the read permission check for reads of security.*,
	// system.*, and trusted.* xattrs, see fs/xattr.c:xattr_permission().
	if ats.MayWrite() || vfs.XattrReadNeedsFilePermission(name) {
		if err := d.checkXattrFilePermissions(creds, name, ats, mode, kuid, kgid); err != nil {
			return err
		}
	}
	return vfs.CheckXattrPermissions(creds, ats, mode, kuid, name)
}

// statInternalMask is the set of stat fields that is set by
// dentry.statInternalTo().
const statInternalMask = linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_INO

// statInternalTo writes fields to stat that are stored in d, and therefore do
// not requiring invoking StatAt on the overlay's layers.
func (d *dentry) statInternalTo(ctx context.Context, opts *vfs.StatOptions, stat *linux.Statx) {
	stat.Mask |= statInternalMask
	if d.isDir() {
		// This is consistent with Linux overlayfs for merged directories
		// (fs/overlayfs/inode.c:ovl_getattr()).
		stat.Nlink = 1
	}
	stat.UID = d.uid.Load()
	stat.GID = d.gid.Load()
	stat.Mode = uint16(d.mode.Load())
	stat.Ino = d.ino.Load()
	stat.DevMajor = d.devMajor.Load()
	stat.DevMinor = d.devMinor.Load()
}

// Preconditions: d.copyMu must be locked for writing.
// +checklocks:d.copyMu
func (d *dentry) updateAfterSetStatLocked(opts *vfs.SetStatOptions) {
	if opts.Stat.Mask&linux.STATX_MODE != 0 {
		// If the mode was changed, the underlying file's ACL may have changed,
		// so recompute the ACL too.
		oldACL := d.accessACL.Load()
		if oldACL != nil {
			newACL := oldACL.Chmod(opts.Stat.Mode)
			mode, equiv := newACL.Mode()
			opts.Stat.Mode = (opts.Stat.Mode &^ linux.PermissionsMask) | (mode & linux.PermissionsMask)
			if equiv {
				d.accessACL.Store(nil)
			} else {
				d.accessACL.Store(&newACL)
			}
		}

		d.mode.Store((d.mode.RacyLoad() & linux.S_IFMT) | uint32(opts.Stat.Mode&^linux.S_IFMT))
	}
	if opts.Stat.Mask&linux.STATX_UID != 0 {
		d.uid.Store(opts.Stat.UID)
	}
	if opts.Stat.Mask&linux.STATX_GID != 0 {
		d.gid.Store(opts.Stat.GID)
	}
}

func (d *dentry) mayDelete(creds *auth.Credentials, child *dentry) error {
	if d.fs.opts.Scratch {
		return nil
	}
	return vfs.CheckDeleteSticky(
		creds,
		linux.FileMode(d.mode.Load()),
		auth.KUID(d.uid.Load()),
		auth.KUID(child.uid.Load()),
		auth.KGID(child.gid.Load()),
	)
}

// credsForCreate returns the creds to use for creation operations.
func (d *dentry) credsForCreate(creds *auth.Credentials, isSGIDSet bool) *auth.Credentials {
	// During creation operations, Linux uses a modified version of fs.creds. It
	// sets the fsuid/fsgid to the caller's fsuid/fsgid.
	key := createCredsKey{
		uid: creds.FilesystemKUID,
		gid: creds.FilesystemKGID,
	}
	if isSGIDSet {
		key.gid = auth.KGID(d.gid.Load())
	}
	if d.fs.creds.FilesystemKUID == key.uid && d.fs.creds.FilesystemKGID == key.gid {
		return d.fs.creds
	}
	d.fs.createCredsMu.Lock()
	defer d.fs.createCredsMu.Unlock()
	newCreds, ok := d.fs.createCreds[key]
	if !ok {
		newCreds = d.fs.creds.Fork()
		newCreds.FilesystemKUID = key.uid
		newCreds.FilesystemKGID = key.gid
		if d.fs.createCreds == nil {
			d.fs.createCreds = make(map[createCredsKey]*auth.Credentials)
		}
		d.fs.createCreds[key] = newCreds
	}
	return newCreds
}

// fileDescription is embedded by overlay implementations of
// vfs.FileDescriptionImpl.
//
// +stateify savable
type fileDescription struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.LockFD
}

func (fd *fileDescription) filesystem() *filesystem {
	return fd.vfsfd.Mount().Filesystem().Impl().(*filesystem)
}

func (fd *fileDescription) dentry() *dentry {
	return fd.vfsfd.Dentry().Impl().(*dentry)
}

// ListXattr implements vfs.FileDescriptionImpl.ListXattr.
func (fd *fileDescription) ListXattr(ctx context.Context, size uint64) ([]string, error) {
	return fd.filesystem().listXattr(ctx, fd.dentry(), auth.CredentialsFromContext(ctx))
}

// GetXattr implements vfs.FileDescriptionImpl.GetXattr.
func (fd *fileDescription) GetXattr(ctx context.Context, opts vfs.GetXattrOptions) (string, error) {
	return fd.filesystem().getXattr(ctx, fd.dentry(), auth.CredentialsFromContext(ctx), &opts)
}

// SetXattr implements vfs.FileDescriptionImpl.SetXattr.
func (fd *fileDescription) SetXattr(ctx context.Context, opts vfs.SetXattrOptions) error {
	fs := fd.filesystem()
	idx := fs.renameLockIndex()
	fs.renameMu.NestedRLock(idx)
	defer fs.renameMu.NestedRUnlock(idx)
	return fs.setXattrLocked(ctx, fd.dentry(), fd.vfsfd.Mount(), auth.CredentialsFromContext(ctx), &opts)
}

// RemoveXattr implements vfs.FileDescriptionImpl.RemoveXattr.
func (fd *fileDescription) RemoveXattr(ctx context.Context, name string) error {
	fs := fd.filesystem()
	idx := fs.renameLockIndex()
	fs.renameMu.NestedRLock(idx)
	defer fs.renameMu.NestedRUnlock(idx)
	return fs.removeXattrLocked(ctx, fd.dentry(), fd.vfsfd.Mount(), auth.CredentialsFromContext(ctx), name)
}

// GetPosixACL implements vfs.FileDescriptionImpl.GetPosixACL.
func (fd *fileDescription) GetPosixACL(ctx context.Context, t vfs.ACLType) (*vfs.PosixACL, error) {
	fs := fd.filesystem()
	idx := fs.renameLockIndex()
	fs.renameMu.NestedRLock(idx)
	defer fs.renameMu.NestedRUnlock(idx)
	return fs.getPosixACLLocked(ctx, fd.dentry(), t)
}

// SetPosixACL implements vfs.FileDescriptionImpl.SetPosixACL.
func (fd *fileDescription) SetPosixACL(ctx context.Context, t vfs.ACLType, acl *vfs.PosixACL, clearSGID bool) (*vfs.PosixACL, linux.FileMode, error) {
	fs := fd.filesystem()
	idx := fs.renameLockIndex()
	fs.renameMu.NestedRLock(idx)
	defer fs.renameMu.NestedRUnlock(idx)
	return fs.setPosixACLLocked(ctx, fd.dentry(), auth.CredentialsFromContext(ctx), fd.vfsfd.Mount(), t, acl, clearSGID)
}

// IsCopiedUp returns true if the given vfs.Dentry is an overlayfs dentry that has
// been copied up to the upper layer.
func IsCopiedUp(d *vfs.Dentry) bool {
	if impl, ok := d.Impl().(*dentry); ok {
		return impl.isCopiedUp()
	}
	return false
}

// IsOnLower returns true if the given vfs.Dentry is an overlayfs dentry that
// exists on the lower layer(s).
func IsOnLower(d *vfs.Dentry) bool {
	if impl, ok := d.Impl().(*dentry); ok {
		return impl.isOnLower()
	}
	return false
}
