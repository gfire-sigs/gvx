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

package tmpfs

import (
	"archive/tar"
	"fmt"
	"io"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/fsutil"
)

const (
	tarBlockSize        = 512
	tarUSTARNameLen     = 100
	tarUSTARMaxOctal11  = 1 << 33 // 8 GiB, 11 octal digits
	tarPAXMaxHeaderSize = 1 << 20 // Matches archive/tar maxSpecialFileSize.
	tarSparseMapMaxSize = 512 << 10
	tarWriteChunkSize   = 32 << 10
	// tarOutputBufferSize is smaller than the 32 KiB io.Copy and sparse-payload
	// chunk size so full chunks bypass bufio.Writer copying on dense exports
	// while small headers, padding, and sparse extents are still batched.
	tarOutputBufferSize = 16 << 10
)

var tarZeroBlock [tarBlockSize]byte

type sparseExtent struct {
	offset uint64
	length uint64
}

func (e sparseExtent) end() uint64 {
	return e.offset + e.length
}

// +checklocks:rf.inode.mu
func (cb *tarDefaultWriterCallbacks) tryWriteSparseRegularFile(ctx context.Context, rf *regularFile, hdr *tar.Header, tw *tar.Writer, dst io.Writer) (bool, error) {
	if hdr.Mode < 0 || hdr.Mode >= tarOctalFieldLimit {
		return false, nil
	}

	size, extents, dataBytes, ok := collectSparseExtents(rf)
	if !ok {
		return false, nil
	}
	extents, dataBytes = fitSparseExtents(extents, size, dataBytes)
	if size-dataBytes < uint64(hostarch.PageSize) {
		return false, nil
	}

	sparseMapBlock := formatSparseMapBlock(extents, size)
	if len(sparseMapBlock) > tarSparseMapMaxSize {
		return false, nil
	}
	physicalSize, ok := sparsePhysicalSizeFits(len(sparseMapBlock), dataBytes)
	if !ok {
		return false, nil
	}

	paxData, mainHdrBlk, err := formatSparseHeaders(hdr, size, physicalSize)
	if err != nil {
		return false, err
	}
	if len(paxData) > tarPAXMaxHeaderSize {
		return false, nil
	}

	if err := tw.Flush(); err != nil {
		return false, err
	}

	dir, base := path.Split(hdr.Name)
	paxName := sanitizeUSTARName(path.Join(dir, "PaxHeaders.0", base), "PaxHeaders.0")
	paxHdrBlk := formatUSTARHeader(paxName, tar.TypeXHeader, 0, 0, 0, int64(len(paxData)), 0)
	if _, err := dst.Write(paxHdrBlk[:]); err != nil {
		return false, err
	}
	if _, err := io.WriteString(dst, paxData); err != nil {
		return false, err
	}
	if pad := tarBlockPadding(int64(len(paxData))); pad > 0 {
		if _, err := dst.Write(tarZeroBlock[:pad]); err != nil {
			return false, err
		}
	}

	if _, err := dst.Write(mainHdrBlk[:]); err != nil {
		return false, err
	}
	if _, err := dst.Write(sparseMapBlock); err != nil {
		return false, err
	}

	if len(extents) > 0 {
		if cb.buf == nil {
			cb.buf = make([]byte, tarWriteChunkSize)
		}
		rw := getRegularFileReadWriter(rf, 0, 0)
		defer putRegularFileReadWriter(rw)
		r := safemem.ToIOReader{Reader: rw}
		for _, ext := range extents {
			rw.off = ext.offset
			rem := ext.length
			for rem > 0 {
				toRead := min(rem, uint64(len(cb.buf)))
				n, readErr := io.ReadFull(r, cb.buf[:toRead])
				if n > 0 {
					if _, writeErr := dst.Write(cb.buf[:n]); writeErr != nil {
						return false, writeErr
					}
					rem -= uint64(n)
				}
				if readErr != nil {
					return false, fmt.Errorf("failed to read sparse extent at offset %d: %w", ext.offset, readErr)
				}
			}
		}
	}

	if pad := tarBlockPadding(physicalSize); pad > 0 {
		if _, err := dst.Write(tarZeroBlock[:pad]); err != nil {
			return false, err
		}
	}
	return true, nil
}

// collectSparseExtents returns coalesced non-hole byte ranges of rf and whether
// rf has at least one page worth of unallocated holes.
//
// +checklocks:rf.inode.mu
func collectSparseExtents(rf *regularFile) (uint64, []sparseExtent, uint64, bool) {
	size := rf.size.RacyLoad()
	if size < uint64(hostarch.PageSize) || size > math.MaxInt64 {
		return 0, nil, 0, false
	}

	rf.dataMu.RLock()
	defer rf.dataMu.RUnlock()
	extents, dataBytes, ok := collectSparseExtentsFromRanges(&rf.data, size)
	if !ok {
		return 0, nil, 0, false
	}
	return size, extents, dataBytes, true
}

func collectSparseExtentsFromRanges(data *fsutil.FileRangeSet, size uint64) ([]sparseExtent, uint64, bool) {
	// Keep the first coalesced extent on the stack so fully dense files do not
	// heap-allocate a slice before discovering they have no holes.
	var first sparseExtent
	var hasFirst bool
	var extents []sparseExtent
	var dataBytes uint64
	for seg := data.FirstSegment(); seg.Ok() && seg.Start() < size; seg = seg.NextSegment() {
		end := min(seg.End(), size)
		length := end - seg.Start()
		switch {
		case !hasFirst:
			first = sparseExtent{offset: seg.Start(), length: length}
			hasFirst = true
		case len(extents) == 0 && first.end() == seg.Start():
			first.length += length
		case len(extents) == 0:
			extents = []sparseExtent{first, {offset: seg.Start(), length: length}}
		case extents[len(extents)-1].end() == seg.Start():
			extents[len(extents)-1].length += length
		default:
			extents = append(extents, sparseExtent{offset: seg.Start(), length: length})
		}
		dataBytes += length
	}
	if size-dataBytes < uint64(hostarch.PageSize) {
		return nil, 0, false
	}
	if hasFirst && len(extents) == 0 {
		extents = []sparseExtent{first}
	}
	return extents, dataBytes, true
}

// fitSparseExtents coalesces small gaps between extents until the encoded PAX
// 1.0 sparse map fits within tarSparseMapMaxSize, stopping as soon as the map
// fits to avoid collapsing remaining holes.
func fitSparseExtents(extents []sparseExtent, size, dataBytes uint64) ([]sparseExtent, uint64) {
	count, unpadded := sparseMapUnpaddedSize(extents, size)
	if unpadded <= tarSparseMapMaxSize {
		return extents, dataBytes
	}
	minGap := uint64(hostarch.PageSize)
	for len(extents) > 1 && unpadded > tarSparseMapMaxSize {
		merged := extents[:1]
		for i, ext := range extents[1:] {
			if unpadded <= tarSparseMapMaxSize {
				merged = append(merged, extents[i+1:]...)
				break
			}
			last := &merged[len(merged)-1]
			if ext.offset-last.end() <= minGap {
				newLength := ext.end() - last.offset
				unpadded -= decimalLen(last.length) + decimalLen(ext.offset) + decimalLen(ext.length) + 2
				unpadded += decimalLen(newLength)
				unpadded -= decimalLen(uint64(count)) - decimalLen(uint64(count-1))
				count--
				last.length = newLength
			} else {
				merged = append(merged, ext)
			}
		}
		extents = merged
		if minGap >= math.MaxUint64/2 {
			break
		}
		minGap <<= 1
	}
	var newDataBytes uint64
	for _, ext := range extents {
		newDataBytes += ext.length
	}
	return extents, newDataBytes
}

func sparseMapUnpaddedSize(extents []sparseExtent, size uint64) (int, int) {
	needsSentinel := len(extents) == 0 || extents[len(extents)-1].end() < size
	count := len(extents)
	if needsSentinel {
		count++
	}
	n := decimalLen(uint64(count)) + 1
	for _, ext := range extents {
		n += decimalLen(ext.offset) + 1 + decimalLen(ext.length) + 1
	}
	if needsSentinel {
		n += decimalLen(size) + 1 + 2 // "0\n"
	}
	return count, n
}

func sparseMapEncodedSize(extents []sparseExtent, size uint64) int {
	_, n := sparseMapUnpaddedSize(extents, size)
	return n + int(tarBlockPadding(int64(n)))
}

func decimalLen(v uint64) int {
	n := 1
	for v >= 10 {
		v /= 10
		n++
	}
	return n
}

// formatSparseMapBlock encodes extents into a 512-byte-padded GNU PAX sparse
// 1.0 map block. When the file ends in a hole (including an all-zero file), a
// trailing zero-length sentinel at EOF is appended so GNU tar restores the
// full logical size.
func formatSparseMapBlock(extents []sparseExtent, size uint64) []byte {
	needsSentinel := len(extents) == 0 || extents[len(extents)-1].end() < size
	count := len(extents)
	if needsSentinel {
		count++
	}
	buf := make([]byte, 0, sparseMapEncodedSize(extents, size))
	buf = strconv.AppendInt(buf, int64(count), 10)
	buf = append(buf, '\n')
	for _, ext := range extents {
		buf = strconv.AppendUint(buf, ext.offset, 10)
		buf = append(buf, '\n')
		buf = strconv.AppendUint(buf, ext.length, 10)
		buf = append(buf, '\n')
	}
	if needsSentinel {
		buf = strconv.AppendUint(buf, size, 10)
		buf = append(buf, '\n', '0', '\n')
	}
	if pad := tarBlockPadding(int64(len(buf))); pad > 0 {
		buf = append(buf, tarZeroBlock[:pad]...)
	}
	return buf
}

// formatSparseHeaders builds the PAX extended header records and main USTAR
// header block for a sparse regular file from a single USTAR-vs-PAX decision
// per field.
//
// Preconditions:
//   - 0 <= hdr.Mode < tarOctalFieldLimit
//   - 0 <= physicalSize < tarUSTARMaxOctal11
func formatSparseHeaders(hdr *tar.Header, realSize uint64, physicalSize int64) (string, [tarBlockSize]byte, error) {
	pax := make(map[string]string, len(hdr.PAXRecords)+6)
	for k, v := range hdr.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			continue
		}
		pax[k] = v
	}
	pax["GNU.sparse.major"] = "1"
	pax["GNU.sparse.minor"] = "0"
	pax["GNU.sparse.name"] = hdr.Name
	pax["GNU.sparse.realsize"] = strconv.FormatUint(realSize, 10)

	var ustarUID int64
	if hdr.Uid >= 0 && int64(hdr.Uid) < tarOctalFieldLimit {
		ustarUID = int64(hdr.Uid)
	} else {
		pax["uid"] = strconv.Itoa(hdr.Uid)
	}
	var ustarGID int64
	if hdr.Gid >= 0 && int64(hdr.Gid) < tarOctalFieldLimit {
		ustarGID = int64(hdr.Gid)
	} else {
		pax["gid"] = strconv.Itoa(hdr.Gid)
	}
	modTime := hdr.ModTime
	if hdr.Format == tar.FormatUnknown {
		modTime = modTime.Round(time.Second)
	}
	var ustarMtime int64
	if sec := modTime.Unix(); sec >= 0 && sec < tarUSTARMaxOctal11 {
		ustarMtime = sec
	}
	if sec := modTime.Unix(); modTime.Nanosecond() != 0 || sec < 0 || sec >= tarUSTARMaxOctal11 {
		pax["mtime"] = formatPAXTime(modTime)
	}

	keys := make([]string, 0, len(pax))
	for k := range pax {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	var sb strings.Builder
	for _, k := range keys {
		rec, err := formatPAXRecord(k, pax[k])
		if err != nil {
			return "", [tarBlockSize]byte{}, err
		}
		sb.WriteString(rec)
	}

	dir, base := path.Split(hdr.Name)
	sparseName := sanitizeUSTARName(path.Join(dir, "GNUSparseFile.0", base), "GNUSparseFile.0")
	mainHdr := formatUSTARHeader(sparseName, tar.TypeReg, hdr.Mode, ustarUID, ustarGID, physicalSize, ustarMtime)
	return sb.String(), mainHdr, nil
}

func formatPAXRecord(k, v string) (string, error) {
	if k == "" || strings.ContainsAny(k, "=\x00") {
		return "", tar.ErrHeader
	}
	const overhead = 3 // ' ', '=', '\n'
	size := len(k) + len(v) + overhead
	size += len(strconv.Itoa(size))
	rec := strconv.Itoa(size) + " " + k + "=" + v + "\n"
	if len(rec) != size {
		size = len(rec)
		rec = strconv.Itoa(size) + " " + k + "=" + v + "\n"
	}
	return rec, nil
}

func formatPAXTime(ts time.Time) string {
	secs, nsecs := ts.Unix(), ts.Nanosecond()
	if nsecs == 0 {
		return strconv.FormatInt(secs, 10)
	}
	sign := ""
	if secs < 0 {
		sign = "-"
		secs = -(secs + 1)
		nsecs = -(nsecs - 1e9)
	}
	return strings.TrimRight(fmt.Sprintf("%s%d.%09d", sign, secs, nsecs), "0")
}

// sanitizeUSTARName produces a safe relative ASCII USTAR name of at most
// tarUSTARNameLen bytes. Non-ASCII and NUL bytes are replaced with '_' rather
// than deleted so sanitization cannot synthesize absolute paths or ".."
// components, and any leading/trailing slashes or trailing ".." components
// produced by truncation are stripped.
func sanitizeUSTARName(name, fallback string) string {
	b := make([]byte, 0, min(len(name), tarUSTARNameLen))
	for i := 0; i < len(name) && len(b) < tarUSTARNameLen; i++ {
		if c := name[i]; c == 0 || c >= 0x80 {
			b = append(b, '_')
		} else {
			b = append(b, c)
		}
	}
	s := strings.TrimLeft(strings.TrimRight(string(b), "/"), "/")
	for strings.HasSuffix(s, "/..") || s == ".." {
		s = strings.TrimRight(strings.TrimSuffix(s, ".."), "/")
	}
	if s == "" {
		return fallback
	}
	return s
}

// ustarHeader is a 512-byte POSIX.1-1988 USTAR tar header block.
//
// +marshal
type ustarHeader struct {
	Name     [100]byte
	Mode     [8]byte
	UID      [8]byte
	GID      [8]byte
	Size     [12]byte
	ModTime  [12]byte
	Checksum [8]byte
	Typeflag byte
	Linkname [100]byte
	Magic    [6]byte
	Version  [2]byte
	Uname    [32]byte
	Gname    [32]byte
	Devmajor [8]byte
	Devminor [8]byte
	Prefix   [155]byte
	_        [12]byte
}

func formatUSTARHeader(name string, typeflag byte, mode, uid, gid, size, mtime int64) [tarBlockSize]byte {
	hdr := ustarHeader{Typeflag: typeflag}
	copy(hdr.Name[:], name)
	copy(hdr.Mode[:], fmt.Sprintf("%07o\x00", mode))
	copy(hdr.UID[:], fmt.Sprintf("%07o\x00", uid))
	copy(hdr.GID[:], fmt.Sprintf("%07o\x00", gid))
	copy(hdr.Size[:], fmt.Sprintf("%011o\x00", size))
	copy(hdr.ModTime[:], fmt.Sprintf("%011o\x00", mtime))
	copy(hdr.Checksum[:], "        ")
	copy(hdr.Magic[:], "ustar\x00")
	copy(hdr.Version[:], "00")

	var blk [tarBlockSize]byte
	hdr.MarshalBytes(blk[:])
	var sum int
	for _, b := range blk {
		sum += int(b)
	}
	copy(hdr.Checksum[:], fmt.Sprintf("%06o\x00 ", sum))
	hdr.MarshalBytes(blk[:])
	return blk
}

func tarBlockPadding(n int64) int64 {
	return -n & (tarBlockSize - 1)
}

// sparsePhysicalSizeFits reports whether the physical sparse payload (map plus
// data extents) fits in the 11-octal-digit USTAR size field (< 8 GiB).
// Emitting a PAX "size" record alongside "GNU.sparse.realsize" causes Python
// 3.11/3.12 tarfile to miscalculate the member boundary and drop subsequent
// archive entries, so larger payloads fall back to dense encoding.
func sparsePhysicalSizeFits(mapLen int, dataBytes uint64) (int64, bool) {
	if mapLen < 0 || dataBytes >= tarUSTARMaxOctal11 || uint64(mapLen) >= tarUSTARMaxOctal11-dataBytes {
		return 0, false
	}
	return int64(mapLen) + int64(dataBytes), true
}
