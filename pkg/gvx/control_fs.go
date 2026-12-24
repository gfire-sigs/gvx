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
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/overlay"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/rpcfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func classifyStatMode(mode uint16) string {
	switch mode & linux.S_IFMT {
	case linux.S_IFREG:
		return "file"
	case linux.S_IFDIR:
		return "dir"
	case linux.S_IFLNK:
		return "symlink"
	default:
		return "other"
	}
}

func statGuestPath(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, guestPath string, follow bool) (control.FSStatResponse, error) {
	cleaned := path.Clean("/" + strings.TrimPrefix(guestPath, "/"))
	pop := vfs.PathOperation{
		Root:               root,
		Start:              root,
		Path:               makeFPath(cleaned),
		FollowFinalSymlink: follow,
	}
	st, err := vfsObj.StatAt(sctx, creds, &pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		if linuxerr.Equals(linuxerr.ENOENT, err) || linuxerr.Equals(linuxerr.ENOTDIR, err) {
			return control.FSStatResponse{Path: cleaned, Exists: false}, nil
		}
		return control.FSStatResponse{}, err
	}
	resp := control.FSStatResponse{
		Path:       cleaned,
		Exists:     true,
		Type:       classifyStatMode(st.Mode),
		Size:       int64(st.Size),
		Mode:       uint32(st.Mode),
		UID:        st.UID,
		GID:        st.GID,
		MtimeNanos: st.Mtime.ToNsec(),
	}
	if st.Mode&linux.S_IFMT == linux.S_IFLNK {
		if target, rlErr := vfsObj.ReadlinkAt(sctx, creds, &pop); rlErr == nil {
			resp.LinkTarget = target
		}
	}
	return resp, nil
}

// withLockedGuestVFS acquires opMu.RLock and guest VFS references for one
// bounded operation. It releases every VFS reference before dropping opMu.
func (s *Sandbox) withLockedGuestVFS(fn func(sctx gvcontext.Context, k *kernel.Kernel, root vfs.VirtualDentry, mntns *vfs.MountNamespace, creds *auth.Credentials) error) error {
	s.opMu.RLock()
	defer s.opMu.RUnlock()
	k, _, err := s.activeKernelNow()
	if err != nil {
		return err
	}
	sctx := k.SupervisorContext()
	root, mntns, err := s.guestRoot(sctx, k)
	if err != nil {
		return err
	}
	defer root.DecRef(sctx)
	defer mntns.DecRef(sctx)

	sctxWithRoot := withGuestVFS(sctx, root, mntns)
	creds := auth.NewRootCredentials(k.RootUserNamespace())
	return fn(sctxWithRoot, k, root, mntns, creds)
}

func (s *Sandbox) handleFSStat(ctx context.Context, stream *control.Stream, raw json.RawMessage) error {
	var req control.FSStatRequest
	if err := decodeParams(raw, &req); err != nil {
		return err
	}
	if strings.TrimSpace(req.Path) == "" {
		return control.NewError(control.CodeInvalidArgument, "path is required")
	}
	if _, _, err := s.activeKernelChecked(ctx); err != nil {
		return err
	}
	var st control.FSStatResponse
	if err := s.withLockedGuestVFS(func(sctx gvcontext.Context, k *kernel.Kernel, root vfs.VirtualDentry, _ *vfs.MountNamespace, creds *auth.Credentials) error {
		var sErr error
		st, sErr = statGuestPath(sctx, k.VFS(), creds, root, req.Path, req.FollowLink)
		if sErr != nil {
			return control.NewErrorf(control.CodeInternal, "stat %q: %v", req.Path, sErr)
		}
		return nil
	}); err != nil {
		return err
	}
	return stream.Reply(st)
}

type exportDirKey struct {
	devMajor uint32
	devMinor uint32
	ino      uint64
}

type vfsNodeID struct {
	devMajor uint32
	devMinor uint32
	ino      uint64
	valid    bool
}

func statNodeID(st linux.Statx) vfsNodeID {
	if st.Mask&linux.STATX_INO == 0 {
		return vfsNodeID{}
	}
	return vfsNodeID{
		devMajor: st.DevMajor,
		devMinor: st.DevMinor,
		ino:      st.Ino,
		valid:    true,
	}
}

func (id vfsNodeID) matches(other vfsNodeID) bool {
	if !id.valid || !other.valid {
		return true
	}
	return id.devMajor == other.devMajor && id.devMinor == other.devMinor && id.ino == other.ino
}

// cancelOnSandboxExit derives a context that cancels when ctx ends or the
// sandbox exits. Callers invoke the returned cleanup function before return.
func (s *Sandbox) cancelOnSandboxExit(ctx context.Context) (context.Context, func()) {
	s.mu.Lock()
	doneCh := s.runDone
	s.mu.Unlock()
	opCtx, cancel := context.WithCancel(ctx)
	if doneCh == nil {
		return opCtx, cancel
	}
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-doneCh:
			cancel()
		case <-opCtx.Done():
		}
	}()
	return opCtx, func() {
		cancel()
		<-watchDone
	}
}

// withExportVFS acquires opMu.RLock and guest VFS references for one bounded
// export operation. It releases every VFS reference before dropping opMu.
func (s *Sandbox) withExportVFS(upperOnly bool, fn func(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, exportRoot vfs.VirtualDentry) error) error {
	return s.withLockedGuestVFS(func(sctx gvcontext.Context, k *kernel.Kernel, root vfs.VirtualDentry, mntns *vfs.MountNamespace, creds *auth.Credentials) error {
		exportRoot := root
		exportCtx := sctx
		if upperOnly {
			upperVD, ok := overlay.UpperRoot(root.Mount().Filesystem())
			if !ok {
				return control.NewError(control.CodeUnsupported, "root filesystem is not an overlay with a writable upper layer")
			}
			baseCtx := k.SupervisorContext()
			defer upperVD.DecRef(baseCtx)
			exportRoot = upperVD
			exportCtx = withGuestVFS(baseCtx, exportRoot, mntns)
		}
		return fn(exportCtx, k.VFS(), creds, exportRoot)
	})
}

func (s *Sandbox) handleFSExport(ctx context.Context, stream *control.Stream, raw json.RawMessage) error {
	var req control.FSExportRequest
	if err := decodeParams(raw, &req); err != nil {
		return err
	}
	target := strings.TrimSpace(req.Path)
	if target == "" {
		target = "/"
	}
	target = path.Clean("/" + strings.TrimPrefix(target, "/"))

	if _, _, err := s.activeKernelChecked(ctx); err != nil {
		return err
	}

	skipPseudo := target == "/" && !req.UpperOnly
	var st control.FSStatResponse
	if err := s.withExportVFS(req.UpperOnly, func(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, exportRoot vfs.VirtualDentry) error {
		var sErr error
		st, sErr = statGuestPath(sctx, vfsObj, creds, exportRoot, target, req.FollowLink)
		if sErr != nil {
			return control.NewErrorf(control.CodeInternal, "stat %q: %v", target, sErr)
		}
		return nil
	}); err != nil {
		return err
	}
	if !st.Exists {
		return control.NewErrorf(control.CodeNotFound, "guest path %q does not exist", target)
	}

	if err := stream.SendResponse(control.FSExportResponse{Stat: st}); err != nil {
		return err
	}

	exportCtx, stopWatch := s.cancelOnSandboxExit(ctx)
	defer stopWatch()

	cw := stream.ChannelWriter(exportCtx, control.ChannelGeneric, req.Compress)
	tw := tar.NewWriter(cw)

	var exportErr error
	if st.Type == "dir" {
		baseName := path.Base(target)
		if target == "/" {
			baseName = ""
		}
		var activeDirs map[exportDirKey]bool
		if req.FollowLink {
			activeDirs = make(map[exportDirKey]bool)
		}
		exportErr = exportDirToTar(exportCtx, s, target, baseName, req.FollowLink, skipPseudo, req.UpperOnly, activeDirs, tw)
	} else {
		exportErr = exportEntryToTar(exportCtx, s, target, path.Base(target), req.FollowLink, req.UpperOnly, tw)
	}
	if exportErr != nil {
		// Do not call tw.Close() so the client never observes valid tar EOF on a
		// truncated archive; dispatchStream cancels the stream on error return.
		return control.NewErrorf(control.CodeInternal, "export %q: %v", target, exportErr)
	}
	if err := tw.Close(); err != nil {
		_ = stream.CloseEvents()
		return err
	}
	err := cw.Close()
	_ = stream.CloseEvents()
	return err
}

func isPseudoRootSubdir(guestPath string) bool {
	return guestPath == "/proc" || guestPath == "/sys" || guestPath == "/dev"
}

func exportDirToTar(
	ctx context.Context,
	s *Sandbox,
	guestDir, tarPrefix string,
	followLink, skipPseudo, upperOnly bool,
	activeDirs map[exportDirKey]bool,
	tw *tar.Writer,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var (
		st     linux.Statx
		opaque bool
		names  []string
	)
	if err := s.withExportVFS(upperOnly, func(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry) error {
		dirPop := vfs.PathOperation{Root: root, Start: root, Path: makeFPath(guestDir), FollowFinalSymlink: followLink}
		var err error
		st, err = vfsObj.StatAt(sctx, creds, &dirPop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			return err
		}
		if upperOnly {
			if val, xErr := vfsObj.GetXattrAt(sctx, creds, &dirPop, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque", Size: 16}); xErr == nil && val == "y" {
				opaque = true
			}
		}
		fd, err := vfsObj.OpenAt(sctx, creds, &dirPop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY | linux.O_NONBLOCK})
		if err != nil {
			return err
		}
		iterErr := fd.IterDirents(sctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
			if d.Name == "." || d.Name == ".." {
				return nil
			}
			names = append(names, d.Name)
			return nil
		}))
		fd.DecRef(sctx)
		return iterErr
	}); err != nil {
		return err
	}
	if activeDirs != nil {
		key := exportDirKey{devMajor: st.DevMajor, devMinor: st.DevMinor, ino: st.Ino}
		if activeDirs[key] {
			return nil
		}
		activeDirs[key] = true
		defer delete(activeDirs, key)
	}
	if tarPrefix != "" {
		hdr := &tar.Header{
			Typeflag: tar.TypeDir,
			Name:     strings.TrimSuffix(tarPrefix, "/") + "/",
			Mode:     int64(st.Mode & 0o7777),
			Uid:      int(st.UID),
			Gid:      int(st.GID),
			ModTime:  time.Unix(0, st.Mtime.ToNsec()),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
	}
	if opaque {
		opqName := ".wh..wh..opq"
		if tarPrefix != "" {
			opqName = path.Join(tarPrefix, opqName)
		}
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     opqName,
			Mode:     0o644,
			Size:     0,
			ModTime:  time.Unix(0, st.Mtime.ToNsec()),
		}); err != nil {
			return err
		}
	}

	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		childGuest := path.Join(guestDir, name)
		if skipPseudo && isPseudoRootSubdir(childGuest) {
			continue
		}
		childTar := name
		if tarPrefix != "" {
			childTar = path.Join(tarPrefix, name)
		}
		var (
			cst     linux.Statx
			missing bool
		)
		if err := s.withExportVFS(upperOnly, func(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry) error {
			cPop := vfs.PathOperation{Root: root, Start: root, Path: makeFPath(childGuest), FollowFinalSymlink: followLink}
			var err error
			cst, err = vfsObj.StatAt(sctx, creds, &cPop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
			if err != nil {
				if linuxerr.Equals(linuxerr.ENOENT, err) {
					missing = true
					return nil
				}
				return err
			}
			return nil
		}); err != nil {
			return err
		}
		if missing {
			continue
		}
		if cst.Mode&linux.S_IFMT == linux.S_IFDIR {
			if err := exportDirToTar(ctx, s, childGuest, childTar, followLink, false, upperOnly, activeDirs, tw); err != nil && !linuxerr.Equals(linuxerr.ENOENT, err) {
				return err
			}
			continue
		}
		if err := exportEntryToTar(ctx, s, childGuest, childTar, followLink, upperOnly, tw); err != nil && !linuxerr.Equals(linuxerr.ENOENT, err) {
			return err
		}
	}
	return nil
}

func exportEntryToTar(
	ctx context.Context,
	s *Sandbox,
	guestPath, tarName string,
	followLink, upperOnly bool,
	tw *tar.Writer,
) error {
	var (
		st         linux.Statx
		linkTarget string
	)
	if err := s.withExportVFS(upperOnly, func(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry) error {
		pop := vfs.PathOperation{Root: root, Start: root, Path: makeFPath(guestPath), FollowFinalSymlink: followLink}
		var err error
		st, err = vfsObj.StatAt(sctx, creds, &pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			return err
		}
		if st.Mode&linux.S_IFMT == linux.S_IFLNK {
			linkTarget, err = vfsObj.ReadlinkAt(sctx, creds, &pop)
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	// Translate overlay whiteouts (char device 0:0) into OCI .wh.<name> entries.
	if upperOnly && st.Mode&linux.S_IFMT == linux.S_IFCHR && st.RdevMajor == 0 && st.RdevMinor == 0 {
		dir, base := path.Split(tarName)
		return tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     dir + ".wh." + base,
			Mode:     0o644,
			Size:     0,
			ModTime:  time.Unix(0, st.Mtime.ToNsec()),
		})
	}
	switch st.Mode & linux.S_IFMT {
	case linux.S_IFLNK:
		return tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeSymlink,
			Name:     tarName,
			Linkname: linkTarget,
			Mode:     int64(st.Mode & 0o7777),
			Uid:      int(st.UID),
			Gid:      int(st.GID),
			ModTime:  time.Unix(0, st.Mtime.ToNsec()),
		})
	case linux.S_IFREG:
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     tarName,
			Size:     int64(st.Size),
			Mode:     int64(st.Mode & 0o7777),
			Uid:      int(st.UID),
			Gid:      int(st.GID),
			ModTime:  time.Unix(0, st.Mtime.ToNsec()),
		}); err != nil {
			return err
		}
		remaining := int64(st.Size)
		var offset int64
		buf := make([]byte, 64<<10)
		for remaining > 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
			want := min(remaining, int64(len(buf)))
			var (
				n    int64
				rErr error
				eof  bool
			)
			if err := s.withExportVFS(upperOnly, func(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry) error {
				pop := vfs.PathOperation{Root: root, Start: root, Path: makeFPath(guestPath), FollowFinalSymlink: followLink}
				fd, err := vfsObj.OpenAt(sctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_NONBLOCK})
				if err != nil {
					if linuxerr.Equals(linuxerr.ENOENT, err) {
						eof = true
						return nil
					}
					return err
				}
				defer fd.DecRef(sctx)
				fdSt, sErr := fd.Stat(sctx, vfs.StatOptions{Mask: linux.STATX_TYPE | linux.STATX_INO})
				if sErr != nil {
					return sErr
				}
				if fdSt.Mode&linux.S_IFMT != linux.S_IFREG {
					eof = true
					return nil
				}
				if !statNodeID(st).matches(statNodeID(fdSt)) {
					eof = true
					return nil
				}
				n, rErr = fd.PRead(sctx, usermem.BytesIOSequence(buf[:want]), offset, vfs.ReadOptions{})
				if offset == 0 && linuxerr.Equals(linuxerr.ESPIPE, rErr) {
					n, rErr = fd.Read(sctx, usermem.BytesIOSequence(buf[:want]), vfs.ReadOptions{})
				}
				if errors.Is(rErr, io.EOF) {
					eof = true
					rErr = nil
				}
				return rErr
			}); err != nil {
				return err
			}
			if n > 0 {
				if _, wErr := tw.Write(buf[:n]); wErr != nil {
					return wErr
				}
				offset += n
				remaining -= n
			}
			if eof || n == 0 {
				break
			}
		}
		// Pad with zeros if the file shrank concurrently while reading.
		for remaining > 0 {
			step := min(remaining, int64(len(buf)))
			clear(buf[:step])
			if _, wErr := tw.Write(buf[:step]); wErr != nil {
				return wErr
			}
			remaining -= step
		}
		return nil
	default:
		// Skip sockets, FIFOs, and device nodes during normal copy/export.
		return nil
	}
}

func cleanRelativeTarName(raw string) (string, bool) {
	if strings.ContainsRune(raw, 0) {
		return "", false
	}
	for seg := range strings.SplitSeq(raw, "/") {
		if seg == ".." {
			return "", false
		}
	}
	cleaned := path.Clean("/" + strings.TrimPrefix(raw, "/"))
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "" || cleaned == "." {
		return "", false
	}
	return cleaned, true
}

func rejectRPCFSBackslash(vd vfs.VirtualDentry, seg string) error {
	if !strings.ContainsRune(seg, '\\') {
		return nil
	}
	mnt := vd.Mount()
	if mnt == nil {
		return nil
	}
	fs := mnt.Filesystem()
	if fs == nil {
		return nil
	}
	if fs.FilesystemType().Name() == rpcfs.Name || overlay.HasLayerFilesystemType(fs, rpcfs.Name) {
		return control.NewErrorf(control.CodeInvalidArgument, "tar import rejects backslash component %q on rpcfs mount", seg)
	}
	return nil
}

// resolveImportDirUnder walks relDir component by component beneath destVD
// without following symlinks, creating missing directories when create is true.
// The caller owns one reference on the returned VirtualDentry.
func resolveImportDirUnder(
	sctx gvcontext.Context,
	vfsObj *vfs.VirtualFilesystem,
	creds *auth.Credentials,
	destVD vfs.VirtualDentry,
	relDir string,
	create bool,
) (vfs.VirtualDentry, error) {
	cur := destVD
	cur.IncRef()
	if relDir == "" || relDir == "." {
		return cur, nil
	}
	for _, seg := range strings.Split(relDir, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if err := rejectRPCFSBackslash(cur, seg); err != nil {
			cur.DecRef(sctx)
			return vfs.VirtualDentry{}, err
		}
		pop := vfs.PathOperation{
			Root:               destVD,
			Start:              cur,
			Path:               makeFPath(seg),
			FollowFinalSymlink: false,
		}
		st, err := vfsObj.StatAt(sctx, creds, &pop, &vfs.StatOptions{Mask: linux.STATX_TYPE})
		if err != nil {
			if !create || !linuxerr.Equals(linuxerr.ENOENT, err) {
				cur.DecRef(sctx)
				return vfs.VirtualDentry{}, err
			}
			if mkErr := vfsObj.MkdirAt(sctx, creds, &pop, &vfs.MkdirOptions{Mode: 0o755}); mkErr != nil && !linuxerr.Equals(linuxerr.EEXIST, mkErr) {
				cur.DecRef(sctx)
				return vfs.VirtualDentry{}, mkErr
			}
			st, err = vfsObj.StatAt(sctx, creds, &pop, &vfs.StatOptions{Mask: linux.STATX_TYPE})
			if err != nil {
				cur.DecRef(sctx)
				return vfs.VirtualDentry{}, err
			}
		}
		if st.Mode&linux.S_IFMT != linux.S_IFDIR {
			cur.DecRef(sctx)
			return vfs.VirtualDentry{}, control.NewErrorf(control.CodeInvalidArgument, "tar import refuses traversing non-directory component %q", seg)
		}
		next, err := vfsObj.GetDentryAt(sctx, creds, &pop, &vfs.GetDentryOptions{CheckSearchable: true})
		cur.DecRef(sctx)
		if err != nil {
			return vfs.VirtualDentry{}, err
		}
		cur = next
	}
	return cur, nil
}

func (s *Sandbox) handleFSImport(ctx context.Context, stream *control.Stream, raw json.RawMessage) error {
	var req control.FSImportRequest
	if err := decodeParams(raw, &req); err != nil {
		return err
	}
	dest := strings.TrimSpace(req.DestPath)
	if dest == "" {
		return control.NewError(control.CodeInvalidArgument, "dest_path is required")
	}
	dest = path.Clean("/" + strings.TrimPrefix(dest, "/"))

	if _, _, err := s.activeKernelChecked(ctx); err != nil {
		return err
	}
	filesWritten, bytesWritten, err := s.importTarToGuest(ctx, stream, dest, req)
	if err != nil {
		return err
	}
	return stream.Reply(control.FSImportResponse{
		FilesWritten: filesWritten,
		BytesWritten: bytesWritten,
	})
}

func resolveImportDestDir(
	sctx gvcontext.Context,
	vfsObj *vfs.VirtualFilesystem,
	rootCreds *auth.Credentials,
	root vfs.VirtualDentry,
	dest string,
	expectedID vfsNodeID,
) (vfs.VirtualDentry, vfsNodeID, error) {
	destPop := vfs.PathOperation{Root: root, Start: root, Path: makeFPath(dest), FollowFinalSymlink: true}
	destSt, err := vfsObj.StatAt(sctx, rootCreds, &destPop, &vfs.StatOptions{Mask: linux.STATX_TYPE})
	if err != nil {
		if linuxerr.Equals(linuxerr.ENOENT, err) || linuxerr.Equals(linuxerr.ENOTDIR, err) {
			return vfs.VirtualDentry{}, vfsNodeID{}, control.NewErrorf(control.CodeNotFound, "destination directory %q does not exist", dest)
		}
		return vfs.VirtualDentry{}, vfsNodeID{}, control.NewErrorf(control.CodeInternal, "stat destination %q: %v", dest, err)
	}
	if destSt.Mode&linux.S_IFMT != linux.S_IFDIR {
		return vfs.VirtualDentry{}, vfsNodeID{}, control.NewErrorf(control.CodeInvalidArgument, "destination %q is not a directory", dest)
	}
	destVD, err := vfsObj.GetDentryAt(sctx, rootCreds, &destPop, &vfs.GetDentryOptions{CheckSearchable: true})
	if err != nil {
		return vfs.VirtualDentry{}, vfsNodeID{}, control.NewErrorf(control.CodeInternal, "resolve destination %q: %v", dest, err)
	}
	vdSt, err := vfsObj.StatAt(sctx, rootCreds, &vfs.PathOperation{Root: destVD, Start: destVD}, &vfs.StatOptions{Mask: linux.STATX_TYPE | linux.STATX_INO})
	if err != nil {
		destVD.DecRef(sctx)
		return vfs.VirtualDentry{}, vfsNodeID{}, control.NewErrorf(control.CodeInternal, "stat destination %q: %v", dest, err)
	}
	if vdSt.Mode&linux.S_IFMT != linux.S_IFDIR {
		destVD.DecRef(sctx)
		return vfs.VirtualDentry{}, vfsNodeID{}, control.NewErrorf(control.CodeInvalidArgument, "destination %q is not a directory", dest)
	}
	actualID := statNodeID(vdSt)
	if expectedID.valid && (!actualID.valid || !expectedID.matches(actualID)) {
		destVD.DecRef(sctx)
		return vfs.VirtualDentry{}, vfsNodeID{}, control.NewErrorf(control.CodeInvalidArgument, "destination %q changed during import", dest)
	}
	return destVD, actualID, nil
}

func resolveImportParentDir(
	sctx gvcontext.Context,
	vfsObj *vfs.VirtualFilesystem,
	rootCreds *auth.Credentials,
	destVD vfs.VirtualDentry,
	dest, relDir string,
	create bool,
) (vfs.VirtualDentry, error) {
	parentVD, err := resolveImportDirUnder(sctx, vfsObj, rootCreds, destVD, relDir, create)
	if err != nil {
		var pe *control.ProtoError
		if errors.As(err, &pe) {
			return vfs.VirtualDentry{}, pe
		}
		action := "resolve"
		if create {
			action = "create"
		}
		return vfs.VirtualDentry{}, control.NewErrorf(control.CodeInternal, "%s parent dir %q: %v", action, path.Join(dest, relDir), err)
	}
	return parentVD, nil
}

// withImportTargetVFS acquires opMu.RLock, pins target.dest against
// target.destID, and resolves target.parentRel without following symlinks.
// It releases every VFS reference before dropping opMu.
func (s *Sandbox) withImportTargetVFS(
	target importTarget,
	createParent bool,
	fn func(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, rootCreds *auth.Credentials, pop *vfs.PathOperation, destVD vfs.VirtualDentry) error,
) error {
	return s.withLockedGuestVFS(func(sctx gvcontext.Context, k *kernel.Kernel, root vfs.VirtualDentry, _ *vfs.MountNamespace, rootCreds *auth.Credentials) error {
		vfsObj := k.VFS()
		destVD, _, err := resolveImportDestDir(sctx, vfsObj, rootCreds, root, target.dest, target.destID)
		if err != nil {
			return err
		}
		defer destVD.DecRef(sctx)
		parentVD, err := resolveImportParentDir(sctx, vfsObj, rootCreds, destVD, target.dest, target.parentRel, createParent)
		if err != nil {
			return err
		}
		defer parentVD.DecRef(sctx)
		if err := rejectRPCFSBackslash(parentVD, target.baseName); err != nil {
			return err
		}
		pop := vfs.PathOperation{
			Root:               destVD,
			Start:              parentVD,
			Path:               makeFPath(target.baseName),
			FollowFinalSymlink: false,
		}
		return fn(sctx, vfsObj, rootCreds, &pop, destVD)
	})
}

func (s *Sandbox) prepareFSImport(dest, rawUser string) (*uint32, *uint32, vfsNodeID, error) {
	var (
		overrideUID *uint32
		overrideGID *uint32
		destID      vfsNodeID
	)
	err := s.withLockedGuestVFS(func(sctx gvcontext.Context, k *kernel.Kernel, root vfs.VirtualDentry, _ *vfs.MountNamespace, rootCreds *auth.Credentials) error {
		vfsObj := k.VFS()
		var rErr error
		overrideUID, overrideGID, rErr = s.resolveFSImportOwner(sctx, vfsObj, rootCreds, root, rawUser)
		if rErr != nil {
			return rErr
		}
		destVD, id, dErr := resolveImportDestDir(sctx, vfsObj, rootCreds, root, dest, vfsNodeID{})
		if dErr != nil {
			return dErr
		}
		destVD.DecRef(sctx)
		destID = id
		return nil
	})
	if err != nil {
		return nil, nil, vfsNodeID{}, err
	}
	return overrideUID, overrideGID, destID, nil
}

// applyImportMetadata applies ownership, mtime, and mode in separate SetStat
// calls so an unprivileged chown failure does not skip mtime or mode updates.
func applyImportMetadata(
	setStat func(linux.Statx) error,
	hdr *tar.Header,
	overrideUID, overrideGID *uint32,
	archive, isSymlink, requireMode bool,
) error {
	if overrideUID != nil {
		_ = setStat(linux.Statx{
			Mask: linux.STATX_UID | linux.STATX_GID,
			UID:  *overrideUID,
			GID:  *overrideGID,
		})
	} else if archive {
		_ = setStat(linux.Statx{
			Mask: linux.STATX_UID | linux.STATX_GID,
			UID:  uint32(max(hdr.Uid, 0)),
			GID:  uint32(max(hdr.Gid, 0)),
		})
	}
	if isSymlink {
		return nil
	}
	if !hdr.ModTime.IsZero() {
		_ = setStat(linux.Statx{
			Mask:  linux.STATX_MTIME,
			Mtime: linux.NsecToStatxTimestamp(hdr.ModTime.UnixNano()),
		})
	}
	if hdr.Mode&0o7777 != 0 {
		err := setStat(linux.Statx{
			Mask: linux.STATX_MODE,
			Mode: uint16(hdr.Mode & 0o7777),
		})
		if requireMode && err != nil {
			return err
		}
	}
	return nil
}

func statVerifiedRegFD(sctx gvcontext.Context, fd *vfs.FileDescription, fullPath string, expectedID vfsNodeID) (vfsNodeID, error) {
	fdSt, err := fd.Stat(sctx, vfs.StatOptions{Mask: linux.STATX_TYPE | linux.STATX_INO})
	if err != nil {
		return vfsNodeID{}, control.NewErrorf(control.CodeInternal, "stat %q: %v", fullPath, err)
	}
	if fdSt.Mode&linux.S_IFMT != linux.S_IFREG {
		return vfsNodeID{}, control.NewErrorf(control.CodeInvalidArgument, "path %q changed to non-regular file during import", fullPath)
	}
	actualID := statNodeID(fdSt)
	if expectedID.valid && (!actualID.valid || !expectedID.matches(actualID)) {
		return vfsNodeID{}, control.NewErrorf(control.CodeInvalidArgument, "path %q changed during import", fullPath)
	}
	return actualID, nil
}

type importTarget struct {
	dest      string
	destID    vfsNodeID
	parentRel string
	baseName  string
	fullPath  string
}

type importOptions struct {
	overrideUID    *uint32
	overrideGID    *uint32
	archive        bool
	noOverwriteDir bool
}

func (s *Sandbox) importDirEntry(target importTarget, hdr *tar.Header, opts importOptions) error {
	return s.withImportTargetVFS(target, true, func(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, rootCreds *auth.Credentials, pop *vfs.PathOperation, _ vfs.VirtualDentry) error {
		mode := linux.FileMode(hdr.Mode & 0o7777)
		if mode == 0 {
			mode = 0o755
		}
		if existing, stErr := vfsObj.StatAt(sctx, rootCreds, pop, &vfs.StatOptions{Mask: linux.STATX_TYPE}); stErr == nil {
			if existing.Mode&linux.S_IFMT != linux.S_IFDIR {
				if opts.noOverwriteDir {
					return control.NewErrorf(control.CodeAlreadyExists, "cannot overwrite non-directory %q with directory", target.fullPath)
				}
				_ = vfsObj.UnlinkAt(sctx, rootCreds, pop)
				if err := vfsObj.MkdirAt(sctx, rootCreds, pop, &vfs.MkdirOptions{Mode: mode}); err != nil {
					return control.NewErrorf(control.CodeInternal, "mkdir %q: %v", target.fullPath, err)
				}
			}
		} else if err := vfsObj.MkdirAt(sctx, rootCreds, pop, &vfs.MkdirOptions{Mode: mode}); err != nil && !linuxerr.Equals(linuxerr.EEXIST, err) {
			return control.NewErrorf(control.CodeInternal, "mkdir %q: %v", target.fullPath, err)
		}
		_ = applyImportMetadata(func(stat linux.Statx) error {
			return vfsObj.SetStatAt(sctx, rootCreds, pop, &vfs.SetStatOptions{Stat: stat})
		}, hdr, opts.overrideUID, opts.overrideGID, opts.archive, false, false)
		return nil
	})
}

func (s *Sandbox) importSymlinkEntry(target importTarget, hdr *tar.Header, opts importOptions) error {
	return s.withImportTargetVFS(target, true, func(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, rootCreds *auth.Credentials, pop *vfs.PathOperation, _ vfs.VirtualDentry) error {
		_ = vfsObj.UnlinkAt(sctx, rootCreds, pop)
		if err := vfsObj.SymlinkAt(sctx, rootCreds, pop, hdr.Linkname); err != nil {
			return control.NewErrorf(control.CodeInternal, "symlink %q: %v", target.fullPath, err)
		}
		_ = applyImportMetadata(func(stat linux.Statx) error {
			return vfsObj.SetStatAt(sctx, rootCreds, pop, &vfs.SetStatOptions{Stat: stat})
		}, hdr, opts.overrideUID, opts.overrideGID, opts.archive, true, false)
		return nil
	})
}

func (s *Sandbox) importLinkEntry(target importTarget, hdr *tar.Header) error {
	linkRel, linkOK := cleanRelativeTarName(hdr.Linkname)
	if !linkOK {
		return control.NewErrorf(control.CodeInvalidArgument, "unsafe hard link target %q", hdr.Linkname)
	}
	return s.withImportTargetVFS(target, true, func(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, rootCreds *auth.Credentials, pop *vfs.PathOperation, destVD vfs.VirtualDentry) error {
		targetParentVD, tpErr := resolveImportDirUnder(sctx, vfsObj, rootCreds, destVD, path.Dir(linkRel), false)
		if tpErr != nil {
			var pe *control.ProtoError
			if errors.As(tpErr, &pe) {
				return pe
			}
			return control.NewErrorf(control.CodeInvalidArgument, "resolve hard link target %q: %v", linkRel, tpErr)
		}
		defer targetParentVD.DecRef(sctx)
		targetBase := path.Base(linkRel)
		if err := rejectRPCFSBackslash(targetParentVD, targetBase); err != nil {
			return err
		}
		targetPop := vfs.PathOperation{Root: destVD, Start: targetParentVD, Path: makeFPath(targetBase), FollowFinalSymlink: false}
		_ = vfsObj.UnlinkAt(sctx, rootCreds, pop)
		if err := vfsObj.LinkAt(sctx, rootCreds, &targetPop, pop); err != nil {
			return control.NewErrorf(control.CodeInternal, "link %q -> %q: %v", target.fullPath, linkRel, err)
		}
		return nil
	})
}

func (s *Sandbox) importRegEntry(target importTarget, hdr *tar.Header, tr *tar.Reader, buf []byte, opts importOptions) (int64, error) {
	mode := linux.FileMode(hdr.Mode & 0o7777)
	if mode == 0 {
		mode = 0o644
	}
	// Keep owner write permission set until chunk writes finish so reopening
	// succeeds on hostfs and rpcfs before final mode restoration.
	openMode := mode | 0o200
	var fileID vfsNodeID
	if err := s.withImportTargetVFS(target, true, func(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, rootCreds *auth.Credentials, pop *vfs.PathOperation, _ vfs.VirtualDentry) error {
		existingReg := false
		if existing, stErr := vfsObj.StatAt(sctx, rootCreds, pop, &vfs.StatOptions{Mask: linux.STATX_TYPE}); stErr == nil {
			switch existing.Mode & linux.S_IFMT {
			case linux.S_IFDIR:
				if opts.noOverwriteDir {
					return control.NewErrorf(control.CodeAlreadyExists, "cannot overwrite directory %q with file", target.fullPath)
				}
				return control.NewErrorf(control.CodeInvalidArgument, "cannot overwrite directory %q with regular file", target.fullPath)
			case linux.S_IFREG:
				existingReg = true
			default:
				// Replace symlinks, FIFOs, sockets, and device nodes rather
				// than following or blocking on them.
				_ = vfsObj.UnlinkAt(sctx, rootCreds, pop)
			}
		}
		openOpts := &vfs.OpenOptions{
			Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_TRUNC | linux.O_NOFOLLOW | linux.O_NONBLOCK,
			Mode:  openMode,
		}
		// Open with O_NONBLOCK and verify S_IFREG so a guest-raced FIFO
		// cannot block the host control goroutine.
		fd, err := vfsObj.OpenAt(sctx, rootCreds, pop, openOpts)
		if err != nil && existingReg && linuxerr.Equals(linuxerr.EACCES, err) {
			if uErr := vfsObj.UnlinkAt(sctx, rootCreds, pop); uErr == nil {
				fd, err = vfsObj.OpenAt(sctx, rootCreds, pop, openOpts)
			}
		}
		if err != nil {
			return control.NewErrorf(control.CodeInternal, "open %q: %v", target.fullPath, err)
		}
		defer fd.DecRef(sctx)
		id, err := statVerifiedRegFD(sctx, fd, target.fullPath, vfsNodeID{})
		if err != nil {
			return err
		}
		fileID = id
		return nil
	}); err != nil {
		return 0, err
	}

	var (
		offset       int64
		bytesWritten int64
	)
	for {
		n, rErr := tr.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if err := s.withImportTargetVFS(target, false, func(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, rootCreds *auth.Credentials, pop *vfs.PathOperation, _ vfs.VirtualDentry) error {
				fd, err := vfsObj.OpenAt(sctx, rootCreds, pop, &vfs.OpenOptions{
					Flags: linux.O_WRONLY | linux.O_NOFOLLOW | linux.O_NONBLOCK,
				})
				if err != nil {
					return control.NewErrorf(control.CodeInternal, "reopen %q: %v", target.fullPath, err)
				}
				defer fd.DecRef(sctx)
				if _, err := statVerifiedRegFD(sctx, fd, target.fullPath, fileID); err != nil {
					return err
				}
				rem := chunk
				for len(rem) > 0 {
					w, wErr := fd.PWrite(sctx, usermem.BytesIOSequence(rem), offset, vfs.WriteOptions{})
					if w > 0 {
						offset += w
						bytesWritten += w
						rem = rem[w:]
					}
					if wErr != nil {
						return control.NewErrorf(control.CodeInternal, "write %q: %v", target.fullPath, wErr)
					}
					if w <= 0 {
						return control.NewErrorf(control.CodeInternal, "write %q: %v", target.fullPath, io.ErrShortWrite)
					}
				}
				return nil
			}); err != nil {
				return bytesWritten, err
			}
		}
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return bytesWritten, control.NewErrorf(control.CodeInvalidArgument, "read tar entry %q: %v", target.fullPath, rErr)
		}
	}

	if err := s.withImportTargetVFS(target, false, func(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, rootCreds *auth.Credentials, pop *vfs.PathOperation, _ vfs.VirtualDentry) error {
		fd, err := vfsObj.OpenAt(sctx, rootCreds, pop, &vfs.OpenOptions{
			Flags: linux.O_WRONLY | linux.O_NOFOLLOW | linux.O_NONBLOCK,
		})
		if err != nil {
			return control.NewErrorf(control.CodeInternal, "reopen %q for metadata: %v", target.fullPath, err)
		}
		defer fd.DecRef(sctx)
		if _, err := statVerifiedRegFD(sctx, fd, target.fullPath, fileID); err != nil {
			return err
		}
		credCtx := auth.ContextWithCredentials(sctx, rootCreds)
		if err := applyImportMetadata(func(stat linux.Statx) error {
			return fd.SetStat(credCtx, vfs.SetStatOptions{Stat: stat})
		}, hdr, opts.overrideUID, opts.overrideGID, opts.archive, false, openMode != mode); err != nil {
			return control.NewErrorf(control.CodeInternal, "set mode on %q: %v", target.fullPath, err)
		}
		return nil
	}); err != nil {
		return bytesWritten, err
	}
	return bytesWritten, nil
}

func (s *Sandbox) importTarToGuest(ctx context.Context, stream *control.Stream, dest string, req control.FSImportRequest) (int, int64, error) {
	overrideUID, overrideGID, destID, err := s.prepareFSImport(dest, req.User)
	if err != nil {
		return 0, 0, err
	}
	opts := importOptions{
		overrideUID:    overrideUID,
		overrideGID:    overrideGID,
		archive:        req.Archive,
		noOverwriteDir: req.NoOverwriteDir,
	}

	importCtx, stopWatch := s.cancelOnSandboxExit(ctx)
	defer stopWatch()

	tr := tar.NewReader(stream.ChannelReader(importCtx, control.ChannelGeneric))
	var (
		filesWritten int
		bytesWritten int64
		buf          = make([]byte, 64<<10)
	)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, 0, control.NewErrorf(control.CodeInvalidArgument, "read tar stream: %v", err)
		}
		rel, ok := cleanRelativeTarName(hdr.Name)
		if !ok {
			if strings.ContainsRune(hdr.Name, 0) {
				return 0, 0, control.NewErrorf(control.CodeInvalidArgument, "unsafe tar path %q contains NUL byte", hdr.Name)
			}
			if strings.Contains(hdr.Name, "..") {
				return 0, 0, control.NewErrorf(control.CodeInvalidArgument, "unsafe tar path %q escapes destination", hdr.Name)
			}
			continue
		}
		target := importTarget{
			dest:      dest,
			destID:    destID,
			parentRel: path.Dir(rel),
			baseName:  path.Base(rel),
			fullPath:  path.Join(dest, rel),
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := s.importDirEntry(target, hdr, opts); err != nil {
				return 0, 0, err
			}
			filesWritten++

		case tar.TypeSymlink:
			if err := s.importSymlinkEntry(target, hdr, opts); err != nil {
				return 0, 0, err
			}
			filesWritten++

		case tar.TypeLink:
			if err := s.importLinkEntry(target, hdr); err != nil {
				return 0, 0, err
			}
			filesWritten++

		case tar.TypeReg, tar.TypeRegA:
			n, err := s.importRegEntry(target, hdr, tr, buf, opts)
			if err != nil {
				return 0, 0, err
			}
			bytesWritten += n
			filesWritten++
		}
	}
	return filesWritten, bytesWritten, nil
}

func (s *Sandbox) resolveFSImportOwner(
	sctx gvcontext.Context,
	vfsObj *vfs.VirtualFilesystem,
	rootCreds *auth.Credentials,
	root vfs.VirtualDentry,
	rawUser string,
) (*uint32, *uint32, error) {
	reqUser := strings.TrimSpace(rawUser)
	if reqUser == "" {
		return nil, nil, nil
	}
	u, _, err := s.resolveExecCredentials(sctx, vfsObj, rootCreds, root, reqUser, nil)
	if err != nil {
		return nil, nil, err
	}
	uid, gid := u.UID, u.GID
	return &uid, &gid, nil
}
