// Copyright 2025 The gVisor Authors.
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

package tmpfs

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// tarRead creates the corresponding dentry and its children from the given
// snapshot tar file.
//
// On success, tarRead also reads the rest of src, so that a pipe writer
// doesn't get EPIPE when src is closed.
func (fs *filesystem) tarRead(ctx context.Context, src io.Reader, cb tarReaderCallbacks) error {
	tr := tar.NewReader(src)

	fs.mu.Lock()
	err := fs.readFromTar(ctx, tr, cb)
	fs.mu.Unlock()
	if err != nil {
		return err
	}

	// Discard record padding or other data after the end-of-archive marker.
	if _, err := io.Copy(io.Discard, src); err != nil {
		return fmt.Errorf("failed to read past the end of the tar archive: %w", err)
	}
	return nil
}

// readFromTar creates the corresponding dentry and its children from the given
// tar reader.
//
// Preconditions:
//   - filesystem.mu must be locked.
func (fs *filesystem) readFromTar(ctx context.Context, tr *tar.Reader, cb tarReaderCallbacks) error {
	pathToInode := map[string]*inode{}
	directoryToHeader := map[string]*tar.Header{}
	fileToHeader := map[string]*tar.Header{}
	symlinkToHeader := map[string]*tar.Header{}
	linkToHeader := map[string]*tar.Header{}
	// Regular file contents are streamed from tr into a detached inode as each
	// entry is read, since tr is sequential. The inode is attached to its parent
	// directory below, once all directories exist.
	headerToRegularFile := map[*tar.Header]*inode{}
	defer func() {
		// Release regular files that were never attached, due to an
		// error or a later entry with the same name.
		for _, ino := range headerToRegularFile {
			ino.decRef(ctx)
		}
	}()
	for {
		header, err := tr.Next()
		if err != nil {
			if err == io.EOF {
				break
			}
			return fmt.Errorf("failed to read tar header: %w", err)
		}

		switch header.Typeflag {
		case tar.TypeDir:
			directoryToHeader[header.Name] = header
		case tar.TypeReg:
			ino, err := fs.newRegularFile(auth.KUID(header.Uid), auth.KGID(header.Gid), linux.FileMode(header.Mode), nil /* parentDir */)
			if err != nil {
				return err
			}
			headerToRegularFile[header] = ino
			if err := cb.regularFileRead(ctx, header, tr, ino.impl.(*regularFile)); err != nil {
				return fmt.Errorf("failed to read file %v: %w", header.Name, err)
			}
			fileToHeader[header.Name] = header
		case tar.TypeFifo, tar.TypeBlock, tar.TypeChar:
			fileToHeader[header.Name] = header
		case tar.TypeSymlink:
			symlinkToHeader[header.Name] = header
		case tar.TypeLink:
			linkToHeader[header.Name] = header
		default:
			return fmt.Errorf("readfrom unsupported file type %v for %v", header.Typeflag, header.Name)
		}
	}
	// Re-create all directories.
	for path, hdr := range directoryToHeader {
		if _, err := fs.mkdirFromTar(hdr, pathToInode, directoryToHeader); err != nil {
			return fmt.Errorf("failed to make directory %v: %w", path, err)
		}
	}
	// Re-create all regular files, FIFOs, block devices, and character devices.
	for path, hdr := range fileToHeader {
		if err := fs.mknodFromTar(hdr, pathToInode, headerToRegularFile); err != nil {
			return fmt.Errorf("failed to make file %v: %w", path, err)
		}
		delete(headerToRegularFile, hdr)
	}
	// Re-create all symlinks.
	for path, hdr := range symlinkToHeader {
		if err := fs.symlinkFromTar(hdr, pathToInode); err != nil {
			return fmt.Errorf("failed to make symlink %v: %w", path, err)
		}
	}
	// Re-create all hard links.
	// Note that hard links are created after the rest of the supported file types
	// since they need to link to existing inodes.
	for path, hdr := range linkToHeader {
		if err := fs.linkFromTar(hdr, pathToInode); err != nil {
			return fmt.Errorf("failed to make hard link %v: %w", path, err)
		}
	}
	return nil
}

// Tar archives store xattrs with the "SCHILY.xattr." prefix in PAXRecords.
const paxXattrPrefix = "SCHILY.xattr."

// setXattrsFromPAXRecords extracts xattrs from hdr.PAXRecords and sets them
// on the inode.
func (i *inode) setXattrsFromPAXRecords(hdr *tar.Header) {
	var xattrs map[string]string
	for k, v := range hdr.PAXRecords {
		if strings.HasPrefix(k, paxXattrPrefix) {
			if xattrs == nil {
				xattrs = make(map[string]string)
			}
			xattrs[strings.TrimPrefix(k, paxXattrPrefix)] = v
		}
	}
	if len(xattrs) > 0 {
		i.xattrs.SetRawXattrs(xattrs)
	}
}

// mkdirFromTar recursively creates a directory and its parent directories
// using the provided headers.
func (fs *filesystem) mkdirFromTar(hdr *tar.Header, pathToInode map[string]*inode, pathToHeader map[string]*tar.Header) (*inode, error) {
	path := hdr.Name
	if ino, ok := pathToInode[hdr.Name]; ok {
		return ino, nil
	}
	if hdr.Name == "./" {
		ino := fs.root.inode
		ino.uid.Store(uint32(hdr.Uid))
		ino.gid.Store(uint32(hdr.Gid))
		acl, defaultACL, err := getACLsFromHeader(hdr)
		if err != nil {
			return nil, err
		}
		ino.accessACL.Store(acl)
		ino.defaultACL.Store(defaultACL)
		ino.mode.Store(uint32(hdr.Mode) | linux.S_IFDIR)
		ino.mtime.Store(hdr.ModTime.UnixNano())
		ino.setXattrsFromPAXRecords(hdr)
		pathToInode[hdr.Name] = ino
		return ino, nil
	}
	dir, name := filepath.Split(strings.TrimSuffix(path, "/"))
	parentInode, ok := pathToInode[dir]
	if !ok {
		parentHdr, ok := pathToHeader[dir]
		if !ok {
			return nil, fmt.Errorf("failed to find header for %v", dir)
		}
		var err error
		// Recursively create the parent directories.
		if parentInode, err = fs.mkdirFromTar(parentHdr, pathToInode, pathToHeader); err != nil {
			return nil, err
		}
	}
	if parentInode.nlink.Load() == maxLinks {
		return nil, fmt.Errorf("maximum number of links reached for %v", dir)
	}
	parentDir, ok := parentInode.impl.(*directory)
	if !ok {
		return nil, fmt.Errorf("parent inode at %v is not a directory", dir)
	}
	childDir, err := fs.newDirectory(auth.KUID(hdr.Uid), auth.KGID(hdr.Gid), linux.FileMode(hdr.Mode), nil /* parentDir */)
	if err != nil {
		return nil, fmt.Errorf("failed to create new directory inode: %v", err)
	}
	acl, defaultACL, err := getACLsFromHeader(hdr)
	if err != nil {
		return nil, err
	}
	childDir.inode.accessACL.Store(acl)
	childDir.inode.defaultACL.Store(defaultACL)
	parentDir.inode.incLinksLocked() // from child's ".."
	parentDir.inode.incRef()         // child directory holds a reference to parent
	childDir.inode.mtime.Store(hdr.ModTime.UnixNano())
	childDir.inode.setXattrsFromPAXRecords(hdr)
	parentDir.insertChildLocked(&childDir.dentry, name)
	pathToInode[path] = childDir.dentry.inode
	return childDir.dentry.inode, nil
}

// mknodFromTar creates a FIFO, block device, or character device file using
// the provided header, or attaches the regular file already created for it in
// headerToRegularFile.
func (fs *filesystem) mknodFromTar(hdr *tar.Header, pathToInode map[string]*inode, headerToRegularFile map[*tar.Header]*inode) error {
	dir, name := filepath.Split(hdr.Name)
	parentInode, ok := pathToInode[dir]
	if !ok {
		return fmt.Errorf("parent directory %v does not exist", dir)
	}
	parentDir, ok := parentInode.impl.(*directory)
	if !ok {
		return fmt.Errorf("%v is not a directory", dir)
	}
	var childInode *inode
	var err error
	switch hdr.Typeflag {
	case tar.TypeReg:
		childInode = headerToRegularFile[hdr]
	case tar.TypeFifo:
		childInode, err = fs.newNamedPipe(auth.KUID(hdr.Uid), auth.KGID(hdr.Gid), linux.FileMode(hdr.Mode), nil /* parentDir */)
	case tar.TypeBlock:
		childInode, err = fs.newDeviceFileLocked(auth.KUID(hdr.Uid), auth.KGID(hdr.Gid), linux.FileMode(hdr.Mode|linux.S_IFBLK), uint32(hdr.Devmajor), uint32(hdr.Devminor), nil /* parentDir */)
	case tar.TypeChar:
		childInode, err = fs.newDeviceFileLocked(auth.KUID(hdr.Uid), auth.KGID(hdr.Gid), linux.FileMode(hdr.Mode|linux.S_IFCHR), uint32(hdr.Devmajor), uint32(hdr.Devminor), nil /* parentDir */)
	default:
		return fmt.Errorf("mknod unsupported file type %v for %v", hdr.Typeflag, hdr.Name)
	}
	if err != nil {
		return err
	}
	acl, defaultACL, err := getACLsFromHeader(hdr)
	if err != nil {
		return err
	}
	childInode.accessACL.Store(acl)
	childInode.defaultACL.Store(defaultACL)
	childInode.mtime.Store(hdr.ModTime.UnixNano())
	childInode.setXattrsFromPAXRecords(hdr)
	child := fs.newDentry(childInode)
	parentDir.insertChildLocked(child, name)
	pathToInode[hdr.Name] = childInode
	return nil
}

// linkFromTar creates a hard link from the given tar header.
func (fs *filesystem) linkFromTar(hdr *tar.Header, pathToInode map[string]*inode) error {
	dir, name := filepath.Split(hdr.Name)
	parentInode, ok := pathToInode[dir]
	if !ok {
		return fmt.Errorf("parent directory %v does not exist", dir)
	}
	parentDir, ok := parentInode.impl.(*directory)
	if !ok {
		return fmt.Errorf("%v is not a directory", dir)
	}
	childInode, ok := pathToInode[hdr.Linkname]
	if !ok {
		return fmt.Errorf("child inode %v does not exist", hdr.Linkname)
	}
	if childInode.nlink.Load() == maxLinks {
		return fmt.Errorf("maximum number of links reached for %s", hdr.Linkname)
	}
	childInode.incLinksLocked()
	child := fs.newDentry(childInode)
	parentDir.insertChildLocked(child, name)
	pathToInode[hdr.Name] = child.inode
	return nil
}

// symlinkFromTar creates a symlink from the given tar header.
func (fs *filesystem) symlinkFromTar(hdr *tar.Header, pathToInode map[string]*inode) error {
	dir, name := filepath.Split(hdr.Name)
	parentInode, ok := pathToInode[dir]
	if !ok {
		return fmt.Errorf("parent directory %v does not exist", dir)
	}
	parentDir, ok := parentInode.impl.(*directory)
	if !ok {
		return fmt.Errorf("%v is not a directory", dir)
	}
	// Linux allocates a page to store symlink targets that have length larger
	// than shortSymlinkLen. Mirror SymlinkAt's accounting so creation and
	// teardown stay balanced; otherwise (*inode).decRef's matching
	// unaccountPages(1) underflows fs.pagesUsed and panics on teardown.
	// See mm/shmem.c:shmem_symlink().
	if len(hdr.Linkname) >= shortSymlinkLen {
		if !fs.accountPages(1) {
			return fmt.Errorf("tmpfs: insufficient space to account for symlink target %q", hdr.Name)
		}
	}
	childInode, err := fs.newSymlink(auth.KUID(hdr.Uid), auth.KGID(hdr.Gid), 0777, hdr.Linkname, nil /* parentDir */)
	if err != nil {
		return fmt.Errorf("failed to create inode from tar: %v", err)
	}
	child := fs.newDentry(childInode)
	acl, defaultACL, err := getACLsFromHeader(hdr)
	if err != nil {
		return err
	}
	child.inode.accessACL.Store(acl)
	child.inode.defaultACL.Store(defaultACL)
	child.inode.mtime.Store(hdr.ModTime.UnixNano())
	child.inode.setXattrsFromPAXRecords(hdr)
	parentDir.insertChildLocked(child, name)
	pathToInode[hdr.Name] = child.inode
	return nil
}

type tarReaderCallbacks interface {
	// regularFileRead reads the regular file with header hdr from tr, and sets
	// the contents and size of rf accordingly.
	regularFileRead(ctx context.Context, hdr *tar.Header, tr *tar.Reader, rf *regularFile) error
}

// tarReadChunkSize is the streaming buffer size used when restoring regular
// file contents from a tar archive.
const tarReadChunkSize = 32 << 10

// tarDefaultReaderCallbacks implements tarReaderCallbacks by reading regular
// file contents from the tar archive while skipping all-zero pages so sparse
// holes do not allocate MemoryFile pages.
type tarDefaultReaderCallbacks struct {
	buf      []byte
	zeroPage []byte
}

func (cb *tarDefaultReaderCallbacks) regularFileRead(ctx context.Context, hdr *tar.Header, tr *tar.Reader, rf *regularFile) error {
	if hdr.Size == 0 {
		// Verify EOF so archive/tar detects unreferenced physical bytes on
		// corrupt zero-logical-size sparse entries.
		var b [1]byte
		if n, err := tr.Read(b[:]); err != io.EOF || n != 0 {
			if err == nil {
				return fmt.Errorf("failed to read file content: unexpected data in zero-size entry")
			}
			return fmt.Errorf("failed to read file content: %w", err)
		}
		return nil
	}
	if cb.buf == nil {
		pageSize := int(hostarch.PageSize)
		cb.buf = make([]byte, max(tarReadChunkSize, pageSize))
		cb.zeroPage = make([]byte, pageSize)
	}
	rf.inode.mu.Lock()
	defer rf.inode.mu.Unlock()
	rw := getRegularFileReadWriter(rf, 0, 0)
	defer putRegularFileReadWriter(rw)

	var fileOff uint64
	for {
		var n int
		var readErr error
		for n < len(cb.buf) {
			var nr int
			nr, readErr = tr.Read(cb.buf[n:])
			n += nr
			if readErr != nil {
				break
			}
		}
		if n > 0 {
			if err := cb.writeSparseChunk(rw, cb.buf[:n], fileOff); err != nil {
				return fmt.Errorf("failed to write file content: %w", err)
			}
			fileOff += uint64(n)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return fmt.Errorf("failed to read file content: %w", readErr)
		}
	}
	if fileOff > rf.size.RacyLoad() {
		if err := rf.truncateNoTimeUpdateLocked(fileOff); err != nil {
			return fmt.Errorf("failed to set file size: %w", err)
		}
	}
	return nil
}

// writeSparseChunk writes non-zero pages of chunk to rw starting at fileOff,
// leaving all-zero pages unallocated as tmpfs holes.
//
// Preconditions:
//   - rw.file.inode.mu must be held.
//   - fileOff must be page-aligned.
func (cb *tarDefaultReaderCallbacks) writeSparseChunk(rw *regularFileReadWriter, chunk []byte, fileOff uint64) error {
	pageSize := len(cb.zeroPage)
	w := safemem.ToIOWriter{Writer: rw}
	for off := 0; off < len(chunk); {
		pageEnd := min(off+pageSize, len(chunk))
		if bytes.Equal(chunk[off:pageEnd], cb.zeroPage[:pageEnd-off]) {
			off = pageEnd
			continue
		}
		runStart := off
		off = pageEnd
		for off < len(chunk) {
			nextEnd := min(off+pageSize, len(chunk))
			if bytes.Equal(chunk[off:nextEnd], cb.zeroPage[:nextEnd-off]) {
				break
			}
			off = nextEnd
		}
		rw.off = fileOff + uint64(runStart)
		if _, err := w.Write(chunk[runStart:off]); err != nil {
			return err
		}
	}
	return nil
}

// TarUpperLayer implements vfs.TarSerializer.TarUpperLayer.
func (fs *filesystem) TarUpperLayer(ctx context.Context, outFD *os.File) error {
	bw := bufio.NewWriterSize(outFD, tarOutputBufferSize)
	if err := fs.tarWrite(ctx, bw, &tarDefaultWriterCallbacks{}); err != nil {
		return err
	}
	return bw.Flush()
}

func (fs *filesystem) tarWrite(ctx context.Context, dst io.Writer, cb tarWriterCallbacks) error {
	tw := tar.NewWriter(dst)

	fs.mu.RLock()
	defer fs.mu.RUnlock()

	err := fs.root.writeToTar(ctx, tw, dst, ".", make(map[uint64]string), cb)
	if err != nil {
		return fmt.Errorf("failed to write dentry to tar: %w", err)
	}

	if err := tw.Close(); err != nil {
		return fmt.Errorf("failed to close tar writer: %w", err)
	}

	return nil
}

// writeToTar recursively writes a dentry and its children to the tar archive.
func (d *dentry) writeToTar(ctx context.Context, tw *tar.Writer, dst io.Writer, baseDir string, inoToPath map[uint64]string, cb tarWriterCallbacks) error {
	path := baseDir
	if d.name != "" {
		path = path + "/" + d.name
	}
	// A regular file's header records its size before its contents are
	// copied. Hold inode.mu across both so that concurrent writes and
	// truncates cannot change the size in between. A hard link entry has no
	// size and no contents, so it does not need inode.mu.
	rf, isReg := d.inode.impl.(*regularFile)
	var isLink bool
	if isReg {
		_, isLink = inoToPath[d.inode.ino]
		if !isLink {
			rf.inode.mu.Lock()
			defer rf.inode.mu.Unlock()
		}
	}
	header, err := d.createTarHeader(path, inoToPath)
	if err != nil {
		return fmt.Errorf("failed to create tar header for %q: %w", path, err)
	}
	if header == nil {
		return nil
	}

	if isReg && !isLink {
		if err := cb.writeRegularFile(ctx, rf, header, tw, dst); err != nil {
			return fmt.Errorf("failed to write file %q: %w", path, err)
		}
		return nil
	}

	if err := tw.WriteHeader(header); err != nil {
		return fmt.Errorf("failed to write tar header for %q: %w", path, err)
	}

	// If the file is a hard link, we don't need to write its content.
	if header.Typeflag == tar.TypeLink {
		return nil
	}

	switch impl := d.inode.impl.(type) {
	case *directory:
		for _, child := range impl.childMap {
			if err := child.writeToTar(ctx, tw, dst, path, inoToPath, cb); err != nil {
				return err
			}
		}
	}

	return nil
}

// tarOctalFieldLimit bounds the mode and device numbers that a PAX header can
// hold. Tar stores them in seven octal digits, and PAX has no extended records
// for them. Headers with larger values (e.g. from imported GNU archives) use
// automatic format selection, which rounds timestamps to seconds.
const tarOctalFieldLimit = 1 << 21

// createTarHeader creates a tar header for the given dentry.
func (d *dentry) createTarHeader(path string, inoToPath map[uint64]string) (*tar.Header, error) {
	if d.isSelfFilestoreWhiteout() {
		// Skip the self filestore whiteout.
		return nil, nil
	}

	header := &tar.Header{
		Name:    path,
		Mode:    int64(d.inode.mode.Load() & ^uint32(linux.S_IFMT)),
		Uid:     int(d.inode.uid.Load()),
		Gid:     int(d.inode.gid.Load()),
		ModTime: time.Unix(0, d.inode.mtime.Load()),
	}
	if d.inode.fs.tarNanosecondTimestamps && header.Mode < tarOctalFieldLimit {
		header.Format = tar.FormatPAX
	}
	// Hard link: Check if the inode has already been written to the tar archive.
	if existingPath, ok := inoToPath[d.inode.ino]; ok {
		header.Typeflag = tar.TypeLink
		header.Linkname = existingPath
		return header, nil
	}

	switch impl := d.inode.impl.(type) {
	case *directory:
		header.Typeflag = tar.TypeDir
		header.Name += "/"
	case *regularFile:
		header.Typeflag = tar.TypeReg
	case *symlink:
		header.Typeflag = tar.TypeSymlink
		header.Linkname = impl.target
	case *namedPipe:
		header.Typeflag = tar.TypeFifo
	case *deviceFile:
		if impl.kind == vfs.BlockDevice {
			header.Typeflag = tar.TypeBlock
		} else {
			header.Typeflag = tar.TypeChar
		}
		header.Devmajor = int64(impl.major)
		header.Devminor = int64(impl.minor)
		if header.Devmajor >= tarOctalFieldLimit || header.Devminor >= tarOctalFieldLimit {
			header.Format = tar.FormatUnknown
		}
	case *socketFile:
		// This is consistent with the behavior of tar(1).
		log.Warningf("Skipping socket file %q while generating tar archive", path)
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported file type for %q", path)
	}

	// Serialize xattrs to PAXRecords.
	if xattrs := d.inode.xattrs.RawXattrs(); len(xattrs) > 0 {
		header.PAXRecords = make(map[string]string, len(xattrs))
		for k, v := range xattrs {
			// archive/tar preserves arbitrary bytes, including empty values, in
			// SCHILY.xattr PAX records, so only the name has to be
			// representable.
			if k == "" || strings.ContainsAny(k, "=\x00") {
				log.Warningf("Skipping xattr (k=%q) for file %q while generating tar archive because the name cannot be represented in a PAX record", k, path)
				continue
			}
			header.PAXRecords[paxXattrPrefix+k] = v
		}
	}

	// Serialize POSIX ACLs to PAXRecords.
	if acl := d.inode.accessACL.Load(); acl != nil {
		if header.PAXRecords == nil {
			header.PAXRecords = make(map[string]string)
		}
		header.PAXRecords[paxXattrPrefix+linux.XATTR_NAME_POSIX_ACL_ACCESS] = aclToPAXRecord(acl)
	}
	if acl := d.inode.defaultACL.Load(); acl != nil {
		if header.PAXRecords == nil {
			header.PAXRecords = make(map[string]string)
		}
		header.PAXRecords[paxXattrPrefix+linux.XATTR_NAME_POSIX_ACL_DEFAULT] = aclToPAXRecord(acl)
	}

	inoToPath[d.inode.ino] = path
	return header, nil
}

// tarWriterCallbacks customizes how regular files are written to the tar
// archive. Callers hold rf.inode.mu across the call.
type tarWriterCallbacks interface {
	// writeRegularFile writes the tar header and contents of rf to the archive.
	// hdr is pre-populated with metadata and Typeflag == tar.TypeReg, and
	// tw.WriteHeader has not yet been called for it.
	//
	// +checklocks:rf.inode.mu
	writeRegularFile(ctx context.Context, rf *regularFile, hdr *tar.Header, tw *tar.Writer, dst io.Writer) error
}

// tarDefaultWriterCallbacks implements tarWriterCallbacks by writing regular
// file contents to the tar archive.
type tarDefaultWriterCallbacks struct {
	buf []byte
}

// +checklocks:rf.inode.mu
func (cb *tarDefaultWriterCallbacks) writeRegularFile(ctx context.Context, rf *regularFile, hdr *tar.Header, tw *tar.Writer, dst io.Writer) error {
	wrote, err := cb.tryWriteSparseRegularFile(ctx, rf, hdr, tw, dst)
	if err != nil {
		return err
	}
	if wrote {
		return nil
	}
	hdr.Size = int64(rf.size.Load())
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("failed to write tar header: %w", err)
	}
	// regularFileReadWriter.ReadToBlocks() does not lock inode.mu, so it can
	// run while inode.mu is held.
	rw := getRegularFileReadWriter(rf, 0, 0)
	defer putRegularFileReadWriter(rw)
	if _, err := io.Copy(tw, safemem.ToIOReader{Reader: rw}); err != nil {
		return fmt.Errorf("failed to write file content to tar: %w", err)
	}
	return nil
}

func aclToPAXRecord(acl *vfs.PosixACL) string {
	// We can use a "fake" root userns for this serialization
	// since the values are KUIDs anyway.
	data := acl.Serialize(auth.NewRootUserNamespace())

	// Base64 encode the ACLs since PaxRecords must be UTF-8 strings.
	// Omit padding characters (RawStdEncoding) to avoid '=' chars
	// as well (which tar PAXRecords disallows).
	dataEncoded := base64.RawStdEncoding.EncodeToString(data)

	return dataEncoded
}

func aclFromHeader(hdr *tar.Header, aclName string) (*vfs.PosixACL, error) {
	record, ok := hdr.PAXRecords[paxXattrPrefix+aclName]
	if !ok {
		return nil, nil
	}

	dataDecoded, err := base64.RawStdEncoding.DecodeString(record)
	if err != nil {
		return &vfs.PosixACL{}, err
	}

	acl, err := vfs.ParsePosixACL(dataDecoded, auth.NewRootUserNamespace())
	if err != nil {
		return &vfs.PosixACL{}, err
	}

	return acl, nil
}

func getACLsFromHeader(hdr *tar.Header) (*vfs.PosixACL, *vfs.PosixACL, error) {
	acl, err := aclFromHeader(hdr, linux.XATTR_NAME_POSIX_ACL_ACCESS)
	if err != nil {
		return nil, nil, err
	}

	defaultACL, err := aclFromHeader(hdr, linux.XATTR_NAME_POSIX_ACL_DEFAULT)
	if err != nil {
		return nil, nil, err
	}

	return acl, defaultACL, nil
}
