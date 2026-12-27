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

package gvx

import (
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

const (
	imageVolumeMaxDepth       = 64
	imageVolumeMinBudgetBytes = 16 << 20
	imageVolumeCopyBufSize    = 64 << 10
)

type vfsInoKey struct {
	devMajor uint32
	devMinor uint32
	ino      uint64
}

type imageVolumeCopyBudget struct {
	entries        int
	maxEntries     int
	bytes          int64
	maxBytes       int64
	cappedByMemory bool
}

func (b *imageVolumeCopyBudget) takeEntry() error {
	b.entries++
	if b.entries > b.maxEntries {
		return fmt.Errorf("image volume entry count exceeds limit (%d; raise fs.image_volume.max_copy_entries): %w", b.maxEntries, linuxerr.ENOSPC)
	}
	return nil
}

func (b *imageVolumeCopyBudget) takeBytes(n int64) error {
	b.bytes += n
	if b.bytes > b.maxBytes {
		if b.cappedByMemory {
			return fmt.Errorf("image volume copied size exceeds limit (%d bytes, capped by --memory; raise --memory): %w", b.maxBytes, linuxerr.ENOSPC)
		}
		return fmt.Errorf("image volume copied size exceeds limit (%d bytes; raise fs.image_volume.max_copy_bytes): %w", b.maxBytes, linuxerr.ENOSPC)
	}
	return nil
}

type plannedImageVolume struct {
	canonical string
	exists    bool
	rootStat  linux.Statx
}

type preparedImageVolume struct {
	canonical string
	exists    bool
	dstVD     vfs.VirtualDentry
}

// validateImageVolumePath requires a clean, non-root guest path outside all
// kernel-owned trees (including /dev/shm, which user mounts may target but
// image Config.Volumes must never replace).
func validateImageVolumePath(p string) bool {
	if strings.ContainsRune(p, 0) {
		return false
	}
	if validateGuestPath(p) != nil {
		return false
	}
	return p != "/dev/shm" && !strings.HasPrefix(p, "/dev/shm/")
}

// mountImageVolumes mounts an ephemeral tmpfs for each OCI Config.Volumes path
// not covered by a user mount, copying any existing lower-layer directory
// contents, modes, ownership, and timestamps into the tmpfs beforehand.
//
// WHY: Images such as docker:dind declare VOLUME /var/lib/docker so that nested
// overlayfs mounts use a non-overlay upper layer. Without an explicit mount,
// /var/lib/docker would sit on the sandbox root overlay and nested overlay
// mounts would fail with EINVAL.
func (s *Sandbox) mountImageVolumes(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry) error {
	if s.resolvedImg == nil || len(s.resolvedImg.Config.Volumes) == 0 {
		return nil
	}
	rawVols := s.resolvedImg.Config.VolumeList()
	if len(rawVols) == 0 {
		return nil
	}

	// Phase 1: resolve every candidate against the live root, reject symlink
	// escapes into "/", kernel submounts, or user mounts, and deduplicate by
	// canonical path before modifying the mount tree.
	maxVolumes := s.cfg.Tuning.Int(tuning.FSImageVolumeMaxCount)
	seen := make(map[string]struct{}, len(rawVols))
	planned := make([]plannedImageVolume, 0, len(rawVols))
	for _, volPath := range rawVols {
		if !validateImageVolumePath(volPath) {
			continue
		}
		target, ok, err := s.resolveImageVolumeTarget(sctx, vfsObj, creds, root, volPath)
		if err != nil {
			return fmt.Errorf("gvx: resolve image volume %s: %w", volPath, err)
		}
		if !ok {
			continue
		}
		if _, dup := seen[target.canonical]; dup {
			continue
		}
		seen[target.canonical] = struct{}{}
		planned = append(planned, target)
		if len(planned) > maxVolumes {
			return fmt.Errorf("gvx: image declares more than %d volumes (raise fs.image_volume.max_count): %w", maxVolumes, linuxerr.ENOSPC)
		}
	}
	if len(planned) == 0 {
		return nil
	}

	sort.Slice(planned, func(i, j int) bool {
		di := strings.Count(planned[i].canonical, "/")
		dj := strings.Count(planned[j].canonical, "/")
		if di != dj {
			return di < dj
		}
		return planned[i].canonical < planned[j].canonical
	})

	// Build the set of descendant mountpoints (other planned image volumes and
	// user mounts) so parent copies skip subtrees that a child mount shadows.
	childMounts := make(map[string]struct{}, len(planned)+len(s.mounts))
	for _, p := range planned {
		childMounts[p.canonical] = struct{}{}
	}
	for _, m := range s.mounts {
		childMounts[m.GuestPath] = struct{}{}
	}

	budget := s.newImageVolumeCopyBudget()
	buf := make([]byte, imageVolumeCopyBufSize)
	shared := imageVolumeCopy{
		tmpfsOpts:   s.guestMemoryTmpfsOptions(),
		childMounts: childMounts,
		budget:      &budget,
		buf:         buf,
	}

	// Phase 2: prepare and populate all tmpfs mounts while the lower root is
	// still unshadowed, avoiding quadratic duplication across nested volumes.
	prepared := make([]preparedImageVolume, 0, len(planned))
	defer func() {
		for _, p := range prepared {
			p.dstVD.DecRef(sctx)
		}
	}()
	for _, target := range planned {
		dstVD, err := prepareImageVolumeTmpfs(sctx, vfsObj, creds, root, target, shared)
		if err != nil {
			return fmt.Errorf("gvx: prepare image volume %s: %w", target.canonical, err)
		}
		prepared = append(prepared, preparedImageVolume{
			canonical: target.canonical,
			exists:    target.exists,
			dstVD:     dstVD,
		})
	}

	// Phase 3: connect mounts from shallowest to deepest so nested volume
	// mountpoints attach cleanly inside their parent volume's tmpfs.
	for _, p := range prepared {
		if !p.exists {
			if err := vfsEnsureDirAll(sctx, vfsObj, creds, root, p.canonical, 0o755); err != nil {
				return fmt.Errorf("gvx: create image volume mountpoint %s: %w", p.canonical, err)
			}
		}
		pop := vfs.PathOperation{
			Root:               root,
			Start:              root,
			Path:               makeFPath(p.canonical),
			FollowFinalSymlink: false,
		}
		if err := vfsObj.ConnectMountAt(sctx, creds, p.dstVD.Mount(), &pop); err != nil {
			return fmt.Errorf("gvx: connect image volume %s: %w", p.canonical, err)
		}
	}
	return nil
}

func (s *Sandbox) newImageVolumeCopyBudget() imageVolumeCopyBudget {
	maxBytes := s.cfg.Tuning.Size(tuning.FSImageVolumeMaxCopyBytes)
	cappedByMemory := false
	if mem := s.cfg.Resources.MemoryBytes; mem > 0 {
		half := max(mem/2, imageVolumeMinBudgetBytes)
		if half < maxBytes {
			maxBytes = half
			cappedByMemory = true
		}
	}
	return imageVolumeCopyBudget{
		maxEntries:     s.cfg.Tuning.Int(tuning.FSImageVolumeMaxCopyEntries),
		maxBytes:       maxBytes,
		cappedByMemory: cappedByMemory,
	}
}

// isCoveredByUserMount reports whether any user-configured mount targets
// volPath directly or covers an ancestor directory of volPath.
func (s *Sandbox) isCoveredByUserMount(volPath string) bool {
	for _, m := range s.mounts {
		if m.GuestPath == volPath || strings.HasPrefix(volPath, m.GuestPath+"/") {
			return true
		}
	}
	return false
}

// resolveImageVolumeTarget walks volPath component-by-component within root,
// resolving symlinks only while staying strictly on root.Mount(), rejecting
// "/", reserved subtrees, user-mounted subtrees, non-directories, dangling
// symlinks (intermediate or final), and symlink loops (ELOOP).
func (s *Sandbox) resolveImageVolumeTarget(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, volPath string) (plannedImageVolume, bool, error) {
	parts := strings.Split(strings.TrimPrefix(volPath, "/"), "/")
	cur := root
	cur.IncRef()
	defer func() {
		if cur.Ok() {
			cur.DecRef(sctx)
		}
	}()

	const dirStatMask = linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_MTIME
	var lastStat linux.Statx
	for idx, comp := range parts {
		lstatPop := vfs.PathOperation{
			Root:               root,
			Start:              cur,
			Path:               makeFPath(comp),
			FollowFinalSymlink: false,
		}
		_, lerr := vfsObj.StatAt(sctx, creds, &lstatPop, &vfs.StatOptions{Mask: linux.STATX_TYPE})
		if linuxerr.Equals(linuxerr.ENOENT, lerr) {
			// Neither comp nor any deeper suffix exists yet. Validate the
			// canonical path formed by cur + remaining clean components.
			if cur.Mount() != root.Mount() {
				return plannedImageVolume{}, false, nil
			}
			ancPath, err := vfsObj.PathnameReachable(sctx, root, cur)
			if err != nil {
				return plannedImageVolume{}, false, err
			}
			tail := append([]string{ancPath}, parts[idx:]...)
			canonical := path.Join(tail...)
			if !validateImageVolumePath(canonical) || s.isCoveredByUserMount(canonical) {
				return plannedImageVolume{}, false, nil
			}
			return plannedImageVolume{canonical: canonical, exists: false}, true, nil
		}
		if linuxerr.Equals(linuxerr.ENOTDIR, lerr) || linuxerr.Equals(linuxerr.ELOOP, lerr) {
			return plannedImageVolume{}, false, nil
		}
		if lerr != nil {
			return plannedImageVolume{}, false, lerr
		}

		followPop := vfs.PathOperation{
			Root:               root,
			Start:              cur,
			Path:               makeFPath(comp),
			FollowFinalSymlink: true,
		}
		next, err := vfsObj.GetDentryAt(sctx, creds, &followPop, &vfs.GetDentryOptions{})
		if err != nil {
			// ENOENT here means a dangling symlink (intermediate or final);
			// ELOOP or ENOTDIR also indicates an unmountable image path.
			if linuxerr.Equals(linuxerr.ENOENT, err) || linuxerr.Equals(linuxerr.ELOOP, err) || linuxerr.Equals(linuxerr.ENOTDIR, err) {
				return plannedImageVolume{}, false, nil
			}
			return plannedImageVolume{}, false, err
		}
		// Never cross onto /proc, /sys, /dev, /dev/shm, /dev/pts, or /sys/fs/cgroup.
		if next.Mount() != root.Mount() {
			next.DecRef(sctx)
			return plannedImageVolume{}, false, nil
		}
		st, err := vfsObj.StatAt(sctx, creds, &vfs.PathOperation{Root: root, Start: next}, &vfs.StatOptions{Mask: dirStatMask})
		if err != nil {
			next.DecRef(sctx)
			return plannedImageVolume{}, false, err
		}
		if st.Mode&linux.S_IFMT != linux.S_IFDIR {
			next.DecRef(sctx)
			return plannedImageVolume{}, false, nil
		}
		cur.DecRef(sctx)
		cur = next
		lastStat = st
	}

	if cur.Mount() != root.Mount() || cur.Dentry() == root.Dentry() {
		return plannedImageVolume{}, false, nil
	}
	canonical, err := vfsObj.PathnameReachable(sctx, root, cur)
	if err != nil {
		return plannedImageVolume{}, false, err
	}
	if !validateImageVolumePath(canonical) || s.isCoveredByUserMount(canonical) {
		return plannedImageVolume{}, false, nil
	}
	return plannedImageVolume{
		canonical: canonical,
		exists:    true,
		rootStat:  lastStat,
	}, true, nil
}

// imageVolumeCopy holds what the copies of all image volumes of one mount
// request share.
type imageVolumeCopy struct {
	// tmpfsOpts holds the options of each tmpfs. The tmpfs keeps the writes of
	// the guest in memory, so the options come from guestMemoryTmpfsOptions.
	tmpfsOpts vfs.GetFilesystemOptions

	// childMounts holds the mountpoints that a copy skips.
	childMounts map[string]struct{}

	// budget limits the entries and the bytes of all copies together.
	budget *imageVolumeCopyBudget

	// buf is the buffer of the file copies.
	buf []byte
}

// prepareImageVolumeTmpfs creates the tmpfs of one image volume with the options
// of shared, and copies the directory of the volume from root into it.
func prepareImageVolumeTmpfs(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, target plannedImageVolume, shared imageVolumeCopy) (vfs.VirtualDentry, error) {
	tmpfsOpts, childMounts, budget, buf := shared.tmpfsOpts, shared.childMounts, shared.budget, shared.buf
	tmpfsOpts.InternalMount = true
	dstFS, dstRoot, err := tmpfs.FilesystemType{}.GetFilesystem(sctx, vfsObj, creds, "", tmpfsOpts)
	if err != nil {
		return vfs.VirtualDentry{}, fmt.Errorf("create tmpfs: %w", err)
	}
	dstMnt := vfsObj.NewDisconnectedMount(dstFS, dstRoot, &vfs.MountOptions{})
	dstFS.DecRef(sctx)
	dstVD := vfs.MakeVirtualDentry(dstMnt, dstRoot)

	ok := false
	defer func() {
		if !ok {
			dstVD.DecRef(sctx)
		}
	}()

	if target.exists {
		srcPop := vfs.PathOperation{
			Root:               root,
			Start:              root,
			Path:               makeFPath(target.canonical),
			FollowFinalSymlink: false,
		}
		srcVD, err := vfsObj.GetDentryAt(sctx, creds, &srcPop, &vfs.GetDentryOptions{})
		if err != nil {
			return vfs.VirtualDentry{}, err
		}
		defer srcVD.DecRef(sctx)

		hardlinks := make(map[vfsInoKey]string)
		if err := copyVFSDirTree(sctx, vfsObj, creds, srcVD, dstVD, target.canonical, "/", 0, childMounts, hardlinks, budget, buf); err != nil {
			return vfs.VirtualDentry{}, fmt.Errorf("populate volume contents: %w", err)
		}
		if err := applyVFSStat(sctx, vfsObj, creds, dstVD, "/", target.rootStat); err != nil {
			return vfs.VirtualDentry{}, fmt.Errorf("apply volume root metadata: %w", err)
		}
	} else {
		rootPop := vfs.PathOperation{Root: dstVD, Start: dstVD, Path: makeFPath("/")}
		if err := vfsObj.SetStatAt(sctx, creds, &rootPop, &vfs.SetStatOptions{
			Stat: linux.Statx{
				Mask: linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID,
				Mode: 0o755,
			},
		}); err != nil {
			return vfs.VirtualDentry{}, fmt.Errorf("set volume root mode: %w", err)
		}
	}

	ok = true
	return dstVD, nil
}

func copyVFSDirTree(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, srcRoot, dstRoot vfs.VirtualDentry, volCanonical, relDir string, depth int, childMounts map[string]struct{}, hardlinks map[vfsInoKey]string, budget *imageVolumeCopyBudget, buf []byte) error {
	if depth > imageVolumeMaxDepth {
		return fmt.Errorf("directory nesting exceeds %d levels at %s", imageVolumeMaxDepth, relDir)
	}
	srcDirPop := vfs.PathOperation{Root: srcRoot, Start: srcRoot, Path: makeFPath(relDir)}
	fd, err := vfsObj.OpenAt(sctx, creds, &srcDirPop, &vfs.OpenOptions{
		Flags: linux.O_RDONLY | linux.O_DIRECTORY,
	})
	if err != nil {
		return err
	}
	var names []string
	iterErr := fd.IterDirents(sctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		if d.Name == "." || d.Name == ".." {
			return nil
		}
		names = append(names, d.Name)
		return nil
	}))
	fd.DecRef(sctx)
	if iterErr != nil {
		return iterErr
	}

	const statMask = linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_MTIME | linux.STATX_INO | linux.STATX_NLINK | linux.STATX_SIZE
	for _, name := range names {
		if err := budget.takeEntry(); err != nil {
			return err
		}
		rel := path.Join(relDir, name)
		absChild := path.Join(volCanonical, rel)
		srcPop := vfs.PathOperation{Root: srcRoot, Start: srcRoot, Path: makeFPath(rel)}
		st, err := vfsObj.StatAt(sctx, creds, &srcPop, &vfs.StatOptions{Mask: statMask})
		if err != nil {
			return fmt.Errorf("stat %s: %w", rel, err)
		}
		dstPop := vfs.PathOperation{Root: dstRoot, Start: dstRoot, Path: makeFPath(rel)}
		switch st.Mode & linux.S_IFMT {
		case linux.S_IFDIR:
			if err := vfsObj.MkdirAt(sctx, creds, &dstPop, &vfs.MkdirOptions{Mode: linux.FileMode(st.Mode & 0o7777)}); err != nil {
				return fmt.Errorf("mkdir %s: %w", rel, err)
			}
			// Skip recursing into descendant mountpoints (nested image volumes
			// or user mounts); the child mount populates or replaces that tree.
			if _, shadowed := childMounts[absChild]; !shadowed {
				if err := copyVFSDirTree(sctx, vfsObj, creds, srcRoot, dstRoot, volCanonical, rel, depth+1, childMounts, hardlinks, budget, buf); err != nil {
					return err
				}
			}
			if err := applyVFSStat(sctx, vfsObj, creds, dstRoot, rel, st); err != nil {
				return fmt.Errorf("setstat %s: %w", rel, err)
			}
		case linux.S_IFREG:
			key := vfsInoKey{devMajor: st.DevMajor, devMinor: st.DevMinor, ino: st.Ino}
			if st.Nlink > 1 {
				if existing, ok := hardlinks[key]; ok {
					oldPop := vfs.PathOperation{Root: dstRoot, Start: dstRoot, Path: makeFPath(existing)}
					if err := vfsObj.LinkAt(sctx, creds, &oldPop, &dstPop); err != nil {
						return fmt.Errorf("link %s -> %s: %w", rel, existing, err)
					}
					continue
				}
			}
			if err := copyVFSRegularFile(sctx, vfsObj, creds, &srcPop, &dstPop, st, budget, buf); err != nil {
				return fmt.Errorf("copy file %s: %w", rel, err)
			}
			if err := applyVFSStat(sctx, vfsObj, creds, dstRoot, rel, st); err != nil {
				return fmt.Errorf("setstat %s: %w", rel, err)
			}
			if st.Nlink > 1 {
				hardlinks[key] = rel
			}
		case linux.S_IFLNK:
			target, err := vfsObj.ReadlinkAt(sctx, creds, &srcPop)
			if err != nil {
				return fmt.Errorf("readlink %s: %w", rel, err)
			}
			if err := vfsObj.SymlinkAt(sctx, creds, &dstPop, target); err != nil {
				return fmt.Errorf("symlink %s: %w", rel, err)
			}
			// Preserve symlink ownership and timestamp; chmod does not apply to symlinks.
			_ = vfsObj.SetStatAt(sctx, creds, &dstPop, &vfs.SetStatOptions{
				Stat: linux.Statx{
					Mask:  linux.STATX_UID | linux.STATX_GID | linux.STATX_MTIME,
					UID:   st.UID,
					GID:   st.GID,
					Mtime: st.Mtime,
				},
			})
		case linux.S_IFIFO, linux.S_IFCHR, linux.S_IFBLK:
			if err := vfsObj.MknodAt(sctx, creds, &dstPop, &vfs.MknodOptions{
				Mode:     linux.FileMode(st.Mode),
				DevMajor: st.RdevMajor,
				DevMinor: st.RdevMinor,
			}); err != nil {
				return fmt.Errorf("mknod %s: %w", rel, err)
			}
			if err := applyVFSStat(sctx, vfsObj, creds, dstRoot, rel, st); err != nil {
				return fmt.Errorf("setstat %s: %w", rel, err)
			}
		case linux.S_IFSOCK:
			// Stale Unix domain socket entries in an OCI layer have no live
			// listener and are skipped, matching Docker volume initialization.
		}
	}
	return nil
}

func copyVFSRegularFile(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, srcPop, dstPop *vfs.PathOperation, st linux.Statx, budget *imageVolumeCopyBudget, buf []byte) error {
	srcFD, err := vfsObj.OpenAt(sctx, creds, srcPop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		return err
	}
	defer srcFD.DecRef(sctx)

	dstFD, err := vfsObj.OpenAt(sctx, creds, dstPop, &vfs.OpenOptions{
		Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_EXCL,
		Mode:  linux.FileMode(st.Mode & 0o7777),
	})
	if err != nil {
		return err
	}
	defer dstFD.DecRef(sctx)

	for {
		n, rerr := srcFD.Read(sctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if n > 0 {
			if err := budget.takeBytes(n); err != nil {
				return err
			}
			written := int64(0)
			for written < n {
				w, werr := dstFD.Write(sctx, usermem.BytesIOSequence(buf[written:n]), vfs.WriteOptions{})
				if werr != nil {
					return werr
				}
				if w <= 0 {
					return io.ErrShortWrite
				}
				written += w
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
		if n == 0 {
			break
		}
	}
	return nil
}

func applyVFSStat(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, rel string, st linux.Statx) error {
	pop := vfs.PathOperation{Root: root, Start: root, Path: makeFPath(rel)}
	return vfsObj.SetStatAt(sctx, creds, &pop, &vfs.SetStatOptions{
		Stat: linux.Statx{
			Mask:  linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_MTIME,
			Mode:  st.Mode & 0o7777,
			UID:   st.UID,
			GID:   st.GID,
			Mtime: st.Mtime,
		},
	})
}
