// Automatically generated marshal implementation. See tools/go_marshal.

package tmpfs

import (
	"io"
	"runtime"
	"unsafe"
	"z.gfire.dev/gvx/pkg/gohacks"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/marshal"
)

// Marshallable types used by this file.
var _ marshal.Marshallable = (*fsckptRegularFileSegment)(nil)
var _ marshal.Marshallable = (*ustarHeader)(nil)

// SizeBytes implements marshal.Marshallable.SizeBytes.
func (f *fsckptRegularFileSegment) SizeBytes() int {
	return 24
}

// MarshalBytes implements marshal.Marshallable.MarshalBytes.
func (f *fsckptRegularFileSegment) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint64(dst[:8], uint64(f.Start))
	dst = dst[8:]
	hostarch.ByteOrder.PutUint64(dst[:8], uint64(f.End))
	dst = dst[8:]
	hostarch.ByteOrder.PutUint64(dst[:8], uint64(f.Value))
	dst = dst[8:]
	return dst
}

// UnmarshalBytes implements marshal.Marshallable.UnmarshalBytes.
func (f *fsckptRegularFileSegment) UnmarshalBytes(src []byte) []byte {
	f.Start = uint64(hostarch.ByteOrder.Uint64(src[:8]))
	src = src[8:]
	f.End = uint64(hostarch.ByteOrder.Uint64(src[:8]))
	src = src[8:]
	f.Value = uint64(hostarch.ByteOrder.Uint64(src[:8]))
	src = src[8:]
	return src
}

// Packed implements marshal.Marshallable.Packed.
//
//go:nosplit
func (f *fsckptRegularFileSegment) Packed() bool {
	return true
}

// MarshalUnsafe implements marshal.Marshallable.MarshalUnsafe.
func (f *fsckptRegularFileSegment) MarshalUnsafe(dst []byte) []byte {
	size := f.SizeBytes()
	gohacks.Memmove(unsafe.Pointer(&dst[0]), unsafe.Pointer(f), uintptr(size))
	return dst[size:]
}

// UnmarshalUnsafe implements marshal.Marshallable.UnmarshalUnsafe.
func (f *fsckptRegularFileSegment) UnmarshalUnsafe(src []byte) []byte {
	size := f.SizeBytes()
	gohacks.Memmove(unsafe.Pointer(f), unsafe.Pointer(&src[0]), uintptr(size))
	return src[size:]
}

// CopyOutN implements marshal.Marshallable.CopyOutN.
func (f *fsckptRegularFileSegment) CopyOutN(cc marshal.CopyContext, addr hostarch.Addr, limit int) (int, error) {
	buf := unsafe.Slice((*byte)(gohacks.Noescape(unsafe.Pointer(f))), f.SizeBytes())

	length, err := cc.CopyOutBytes(addr, buf[:limit]) // escapes: okay.
	// Since we bypassed the compiler's escape analysis, indicate that f
	// must live until the use above.
	runtime.KeepAlive(f) // escapes: replaced by intrinsic.
	return length, err
}

// CopyOut implements marshal.Marshallable.CopyOut.
func (f *fsckptRegularFileSegment) CopyOut(cc marshal.CopyContext, addr hostarch.Addr) (int, error) {
	return f.CopyOutN(cc, addr, f.SizeBytes())
}

// CopyInN implements marshal.Marshallable.CopyInN.
func (f *fsckptRegularFileSegment) CopyInN(cc marshal.CopyContext, addr hostarch.Addr, limit int) (int, error) {
	buf := unsafe.Slice((*byte)(gohacks.Noescape(unsafe.Pointer(f))), f.SizeBytes())

	length, err := cc.CopyInBytes(addr, buf[:limit]) // escapes: okay.
	// Since we bypassed the compiler's escape analysis, indicate that f
	// must live until the use above.
	runtime.KeepAlive(f) // escapes: replaced by intrinsic.
	return length, err
}

// CopyIn implements marshal.Marshallable.CopyIn.
func (f *fsckptRegularFileSegment) CopyIn(cc marshal.CopyContext, addr hostarch.Addr) (int, error) {
	return f.CopyInN(cc, addr, f.SizeBytes())
}

// WriteTo implements io.WriterTo.WriteTo.
func (f *fsckptRegularFileSegment) WriteTo(writer io.Writer) (int64, error) {
	buf := unsafe.Slice((*byte)(gohacks.Noescape(unsafe.Pointer(f))), f.SizeBytes())

	length, err := writer.Write(buf)
	// Since we bypassed the compiler's escape analysis, indicate that f
	// must live until the use above.
	runtime.KeepAlive(f) // escapes: replaced by intrinsic.
	return int64(length), err
}

// CopyCheckpointRegularFileSegmentSliceIn copies in a slice of fsckptRegularFileSegment objects from the task's memory.
func CopyCheckpointRegularFileSegmentSliceIn(cc marshal.CopyContext, addr hostarch.Addr, dst []fsckptRegularFileSegment) (int, error) {
	count := len(dst)
	if count == 0 {
		return 0, nil
	}
	size := (*fsckptRegularFileSegment)(nil).SizeBytes()

	buf := unsafe.Slice((*byte)(gohacks.Noescape(unsafe.Pointer(unsafe.SliceData(dst)))), size*count)

	length, err := cc.CopyInBytes(addr, buf)
	// Since we bypassed the compiler's escape analysis, indicate that dst
	// must live until the use above.
	runtime.KeepAlive(dst) // escapes: replaced by intrinsic.
	return length, err
}

// CopyCheckpointRegularFileSegmentSliceOut copies a slice of fsckptRegularFileSegment objects to the task's memory.
func CopyCheckpointRegularFileSegmentSliceOut(cc marshal.CopyContext, addr hostarch.Addr, src []fsckptRegularFileSegment) (int, error) {
	count := len(src)
	if count == 0 {
		return 0, nil
	}
	size := (*fsckptRegularFileSegment)(nil).SizeBytes()

	buf := unsafe.Slice((*byte)(gohacks.Noescape(unsafe.Pointer(unsafe.SliceData(src)))), size*count)

	length, err := cc.CopyOutBytes(addr, buf)
	// Since we bypassed the compiler's escape analysis, indicate that src
	// must live until the use above.
	runtime.KeepAlive(src) // escapes: replaced by intrinsic.
	return length, err
}

// MarshalUnsafeCheckpointRegularFileSegmentSlice is like fsckptRegularFileSegment.MarshalUnsafe, but for a []fsckptRegularFileSegment.
func MarshalUnsafeCheckpointRegularFileSegmentSlice(src []fsckptRegularFileSegment, dst []byte) []byte {
	count := len(src)
	if count == 0 {
		return dst
	}

	size := (*fsckptRegularFileSegment)(nil).SizeBytes()
	buf := dst[:size*count]
	gohacks.Memmove(unsafe.Pointer(&buf[0]), unsafe.Pointer(&src[0]), uintptr(len(buf)))
	return dst[size*count:]
}

// UnmarshalUnsafeCheckpointRegularFileSegmentSlice is like fsckptRegularFileSegment.UnmarshalUnsafe, but for a []fsckptRegularFileSegment.
func UnmarshalUnsafeCheckpointRegularFileSegmentSlice(dst []fsckptRegularFileSegment, src []byte) []byte {
	count := len(dst)
	if count == 0 {
		return src
	}

	size := (*fsckptRegularFileSegment)(nil).SizeBytes()
	buf := src[:size*count]
	gohacks.Memmove(unsafe.Pointer(&dst[0]), unsafe.Pointer(&buf[0]), uintptr(len(buf)))
	return src[size*count:]
}

// ReadCheckpointRegularFileSegmentSlice reads a []fsckptRegularFileSegment. It returns the number of bytes read
func ReadCheckpointRegularFileSegmentSlice(src io.Reader, dst []fsckptRegularFileSegment) (int, error) {
	count := len(dst)
	if count == 0 {
		return 0, nil
	}
	size := (*fsckptRegularFileSegment)(nil).SizeBytes()

	buf := unsafe.Slice((*byte)(gohacks.Noescape(unsafe.Pointer(unsafe.SliceData(dst)))), size*count)

	length, err := io.ReadFull(src, buf)
	// Since we bypassed the compiler's escape analysis, indicate that dst
	// must live until the use above.
	runtime.KeepAlive(dst) // escapes: replaced by intrinsic.
	return length, err
}

// WriteCheckpointRegularFileSegmentSlice is like fsckptRegularFileSegment.WriteTo, but for a []fsckptRegularFileSegment.
func WriteCheckpointRegularFileSegmentSlice(dst io.Writer, src []fsckptRegularFileSegment) (int, error) {
	count := len(src)
	if count == 0 {
		return 0, nil
	}
	size := (*fsckptRegularFileSegment)(nil).SizeBytes()

	buf := unsafe.Slice((*byte)(gohacks.Noescape(unsafe.Pointer(unsafe.SliceData(src)))), size*count)

	length, err := dst.Write(buf)
	// Since we bypassed the compiler's escape analysis, indicate that src
	// must live until the use above.
	runtime.KeepAlive(src) // escapes: replaced by intrinsic.
	return length, err
}

// SizeBytes implements marshal.Marshallable.SizeBytes.
func (u *ustarHeader) SizeBytes() int {
	return 1 +
		1*100 +
		1*8 +
		1*8 +
		1*8 +
		1*12 +
		1*12 +
		1*8 +
		1*100 +
		1*6 +
		1*2 +
		1*32 +
		1*32 +
		1*8 +
		1*8 +
		1*155 +
		1*12
}

// MarshalBytes implements marshal.Marshallable.MarshalBytes.
func (u *ustarHeader) MarshalBytes(dst []byte) []byte {
	for idx := 0; idx < 100; idx++ {
		dst[0] = byte(u.Name[idx])
		dst = dst[1:]
	}
	for idx := 0; idx < 8; idx++ {
		dst[0] = byte(u.Mode[idx])
		dst = dst[1:]
	}
	for idx := 0; idx < 8; idx++ {
		dst[0] = byte(u.UID[idx])
		dst = dst[1:]
	}
	for idx := 0; idx < 8; idx++ {
		dst[0] = byte(u.GID[idx])
		dst = dst[1:]
	}
	for idx := 0; idx < 12; idx++ {
		dst[0] = byte(u.Size[idx])
		dst = dst[1:]
	}
	for idx := 0; idx < 12; idx++ {
		dst[0] = byte(u.ModTime[idx])
		dst = dst[1:]
	}
	for idx := 0; idx < 8; idx++ {
		dst[0] = byte(u.Checksum[idx])
		dst = dst[1:]
	}
	dst[0] = byte(u.Typeflag)
	dst = dst[1:]
	for idx := 0; idx < 100; idx++ {
		dst[0] = byte(u.Linkname[idx])
		dst = dst[1:]
	}
	for idx := 0; idx < 6; idx++ {
		dst[0] = byte(u.Magic[idx])
		dst = dst[1:]
	}
	for idx := 0; idx < 2; idx++ {
		dst[0] = byte(u.Version[idx])
		dst = dst[1:]
	}
	for idx := 0; idx < 32; idx++ {
		dst[0] = byte(u.Uname[idx])
		dst = dst[1:]
	}
	for idx := 0; idx < 32; idx++ {
		dst[0] = byte(u.Gname[idx])
		dst = dst[1:]
	}
	for idx := 0; idx < 8; idx++ {
		dst[0] = byte(u.Devmajor[idx])
		dst = dst[1:]
	}
	for idx := 0; idx < 8; idx++ {
		dst[0] = byte(u.Devminor[idx])
		dst = dst[1:]
	}
	for idx := 0; idx < 155; idx++ {
		dst[0] = byte(u.Prefix[idx])
		dst = dst[1:]
	}
	// Padding: dst[:sizeof(byte)*12] ~= [12]byte{0}
	dst = dst[1*(12):]
	return dst
}

// UnmarshalBytes implements marshal.Marshallable.UnmarshalBytes.
func (u *ustarHeader) UnmarshalBytes(src []byte) []byte {
	for idx := 0; idx < 100; idx++ {
		u.Name[idx] = src[0]
		src = src[1:]
	}
	for idx := 0; idx < 8; idx++ {
		u.Mode[idx] = src[0]
		src = src[1:]
	}
	for idx := 0; idx < 8; idx++ {
		u.UID[idx] = src[0]
		src = src[1:]
	}
	for idx := 0; idx < 8; idx++ {
		u.GID[idx] = src[0]
		src = src[1:]
	}
	for idx := 0; idx < 12; idx++ {
		u.Size[idx] = src[0]
		src = src[1:]
	}
	for idx := 0; idx < 12; idx++ {
		u.ModTime[idx] = src[0]
		src = src[1:]
	}
	for idx := 0; idx < 8; idx++ {
		u.Checksum[idx] = src[0]
		src = src[1:]
	}
	u.Typeflag = src[0]
	src = src[1:]
	for idx := 0; idx < 100; idx++ {
		u.Linkname[idx] = src[0]
		src = src[1:]
	}
	for idx := 0; idx < 6; idx++ {
		u.Magic[idx] = src[0]
		src = src[1:]
	}
	for idx := 0; idx < 2; idx++ {
		u.Version[idx] = src[0]
		src = src[1:]
	}
	for idx := 0; idx < 32; idx++ {
		u.Uname[idx] = src[0]
		src = src[1:]
	}
	for idx := 0; idx < 32; idx++ {
		u.Gname[idx] = src[0]
		src = src[1:]
	}
	for idx := 0; idx < 8; idx++ {
		u.Devmajor[idx] = src[0]
		src = src[1:]
	}
	for idx := 0; idx < 8; idx++ {
		u.Devminor[idx] = src[0]
		src = src[1:]
	}
	for idx := 0; idx < 155; idx++ {
		u.Prefix[idx] = src[0]
		src = src[1:]
	}
	// Padding: ~ copy([12]byte(u._), src[:sizeof(byte)*12])
	src = src[1*(12):]
	return src
}

// Packed implements marshal.Marshallable.Packed.
//
//go:nosplit
func (u *ustarHeader) Packed() bool {
	return true
}

// MarshalUnsafe implements marshal.Marshallable.MarshalUnsafe.
func (u *ustarHeader) MarshalUnsafe(dst []byte) []byte {
	size := u.SizeBytes()
	gohacks.Memmove(unsafe.Pointer(&dst[0]), unsafe.Pointer(u), uintptr(size))
	return dst[size:]
}

// UnmarshalUnsafe implements marshal.Marshallable.UnmarshalUnsafe.
func (u *ustarHeader) UnmarshalUnsafe(src []byte) []byte {
	size := u.SizeBytes()
	gohacks.Memmove(unsafe.Pointer(u), unsafe.Pointer(&src[0]), uintptr(size))
	return src[size:]
}

// CopyOutN implements marshal.Marshallable.CopyOutN.
func (u *ustarHeader) CopyOutN(cc marshal.CopyContext, addr hostarch.Addr, limit int) (int, error) {
	buf := unsafe.Slice((*byte)(gohacks.Noescape(unsafe.Pointer(u))), u.SizeBytes())

	length, err := cc.CopyOutBytes(addr, buf[:limit]) // escapes: okay.
	// Since we bypassed the compiler's escape analysis, indicate that u
	// must live until the use above.
	runtime.KeepAlive(u) // escapes: replaced by intrinsic.
	return length, err
}

// CopyOut implements marshal.Marshallable.CopyOut.
func (u *ustarHeader) CopyOut(cc marshal.CopyContext, addr hostarch.Addr) (int, error) {
	return u.CopyOutN(cc, addr, u.SizeBytes())
}

// CopyInN implements marshal.Marshallable.CopyInN.
func (u *ustarHeader) CopyInN(cc marshal.CopyContext, addr hostarch.Addr, limit int) (int, error) {
	buf := unsafe.Slice((*byte)(gohacks.Noescape(unsafe.Pointer(u))), u.SizeBytes())

	length, err := cc.CopyInBytes(addr, buf[:limit]) // escapes: okay.
	// Since we bypassed the compiler's escape analysis, indicate that u
	// must live until the use above.
	runtime.KeepAlive(u) // escapes: replaced by intrinsic.
	return length, err
}

// CopyIn implements marshal.Marshallable.CopyIn.
func (u *ustarHeader) CopyIn(cc marshal.CopyContext, addr hostarch.Addr) (int, error) {
	return u.CopyInN(cc, addr, u.SizeBytes())
}

// WriteTo implements io.WriterTo.WriteTo.
func (u *ustarHeader) WriteTo(writer io.Writer) (int64, error) {
	buf := unsafe.Slice((*byte)(gohacks.Noescape(unsafe.Pointer(u))), u.SizeBytes())

	length, err := writer.Write(buf)
	// Since we bypassed the compiler's escape analysis, indicate that u
	// must live until the use above.
	runtime.KeepAlive(u) // escapes: replaced by intrinsic.
	return int64(length), err
}
