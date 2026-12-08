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

package linux

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// setxattrArgs stores submit-time copied arguments for IORING_OP_FSETXATTR and
// IORING_OP_SETXATTR.
//
// +stateify savable
type setxattrArgs struct {
	Path  string
	Name  string
	Value string
	Flags uint32
}

func (*setxattrArgs) Release(context.Context) {}

// getxattrArgs stores submit-time copied arguments for IORING_OP_FGETXATTR and
// IORING_OP_GETXATTR.
//
// +stateify savable
type getxattrArgs struct {
	Path      string
	Name      string
	ValueAddr hostarch.Addr
	Size      uint32
}

func (*getxattrArgs) Release(context.Context) {}

func init() {
	iouring.RegisterOp(linux.IORING_OP_FSETXATTR, iouring.OpDesc{
		Name:  "FSETXATTR",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedFile,
		Prep:  prepIOUringFsetxattr,
		Issue: issueIOUringFsetxattr,
	})
	iouring.RegisterOp(linux.IORING_OP_SETXATTR, iouring.OpDesc{
		Name:  "SETXATTR",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedPath,
		Prep:  prepIOUringSetxattr,
		Issue: issueIOUringSetxattr,
	})
	iouring.RegisterOp(linux.IORING_OP_FGETXATTR, iouring.OpDesc{
		Name:  "FGETXATTR",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedFile | iouring.OpCapNeedDataIO | iouring.OpCapCheckpointRestartable,
		Prep:  prepIOUringFgetxattr,
		Issue: issueIOUringFgetxattr,
	})
	iouring.RegisterOp(linux.IORING_OP_GETXATTR, iouring.OpDesc{
		Name:  "GETXATTR",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedPath | iouring.OpCapNeedDataIO | iouring.OpCapCheckpointRestartable,
		Prep:  prepIOUringGetxattr,
		Issue: issueIOUringGetxattr,
	})
}

func copyInIOUringXattrName(pc iouring.PrepContext, req *iouring.Request, addr hostarch.Addr) (string, error) {
	if addr == 0 {
		return "", linuxerr.EFAULT
	}
	name, err := pc.CopyInString(addr, linux.XATTR_NAME_MAX+1)
	if err != nil {
		if linuxerr.Equals(linuxerr.ENAMETOOLONG, err) {
			return "", linuxerr.ERANGE
		}
		return "", err
	}
	if len(name) == 0 {
		return "", linuxerr.ERANGE
	}
	if err := req.ChargePrepBytes(uint64(len(name))); err != nil {
		return "", err
	}
	return name, nil
}

func copyInIOUringXattrValue(pc iouring.PrepContext, req *iouring.Request, addr hostarch.Addr, size uint32) (string, error) {
	if size > linux.XATTR_SIZE_MAX {
		return "", linuxerr.E2BIG
	}
	if size == 0 {
		return "", nil
	}
	if addr == 0 {
		return "", linuxerr.EFAULT
	}
	if err := req.ChargePrepBytes(uint64(size)); err != nil {
		return "", err
	}
	buf := make([]byte, size)
	if _, err := pc.CopyInBytes(addr, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func copyOutIOUringXattrValue(ic *iouring.IssueContext, req *iouring.Request, addr hostarch.Addr, size uint32, value string) iouring.Result {
	if size == 0 {
		return iouring.Result{Res: int32(len(value))}
	}
	if len(value) > int(size) {
		if size >= linux.XATTR_SIZE_MAX {
			return iouring.Result{Err: linuxerr.E2BIG}
		}
		return iouring.Result{Err: linuxerr.ERANGE}
	}
	if len(value) == 0 {
		return iouring.Result{Res: 0}
	}
	uio := req.DataIO()
	if uio == nil || addr == 0 {
		return iouring.Result{Err: linuxerr.EFAULT}
	}
	n, err := uio.CopyOut(ic.Ctx, addr, []byte(value), usermem.IOOpts{})
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: int32(n)}
}

func prepIOUringFsetxattr(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/xattr.c:io_fsetxattr_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	if flags&^(linux.XATTR_CREATE|linux.XATTR_REPLACE) != 0 {
		return linuxerr.EINVAL
	}
	name, err := copyInIOUringXattrName(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	value, err := copyInIOUringXattrValue(pc, req, hostarch.Addr(sqe.OffOrAddrOrCmdOp), sqe.Len)
	if err != nil {
		return err
	}
	req.SetArgs(&setxattrArgs{
		Name:  name,
		Value: value,
		Flags: flags,
	})
	return nil
}

func issueIOUringFsetxattr(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil || file.StatusFlags()&linux.O_PATH != 0 {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*setxattrArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if err := file.SetXattr(ic.Ctx, &vfs.SetXattrOptions{
		Name:  args.Name,
		Value: args.Value,
		Flags: args.Flags,
	}); err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringSetxattr(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/xattr.c:io_setxattr_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	if flags&^(linux.XATTR_CREATE|linux.XATTR_REPLACE) != 0 {
		return linuxerr.EINVAL
	}
	path, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.Addr3()))
	if err != nil {
		return err
	}
	name, err := copyInIOUringXattrName(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	value, err := copyInIOUringXattrValue(pc, req, hostarch.Addr(sqe.OffOrAddrOrCmdOp), sqe.Len)
	if err != nil {
		return err
	}
	req.SetArgs(&setxattrArgs{
		Path:  path,
		Name:  name,
		Value: value,
		Flags: flags,
	})
	return nil
}

func issueIOUringSetxattr(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*setxattrArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	k := kernel.KernelFromContext(ic.Ctx)
	creds := auth.CredentialsFromContext(ic.Ctx)
	if k == nil || creds == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	pop, err := getIOUringPathOperation(ic, req, linux.AT_FDCWD, fspath.Parse(args.Path), disallowEmptyPath, followFinalSymlink, 0)
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer pop.Release(ic.Ctx)

	if err := k.VFS().SetXattrAt(ic.Ctx, creds, &pop.pop, &vfs.SetXattrOptions{
		Name:  args.Name,
		Value: args.Value,
		Flags: args.Flags,
	}); err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringFgetxattr(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/xattr.c:io_fgetxattr_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	if sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	name, err := copyInIOUringXattrName(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	req.SetArgs(&getxattrArgs{
		Name:      name,
		ValueAddr: hostarch.Addr(sqe.OffOrAddrOrCmdOp),
		Size:      min(sqe.Len, linux.XATTR_SIZE_MAX),
	})
	return nil
}

func issueIOUringFgetxattr(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil || file.StatusFlags()&linux.O_PATH != 0 {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*getxattrArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	value, err := file.GetXattr(ic.Ctx, &vfs.GetXattrOptions{
		Name: args.Name,
		Size: uint64(args.Size),
	})
	if err != nil {
		return iouring.Result{Err: err}
	}
	return copyOutIOUringXattrValue(ic, req, args.ValueAddr, args.Size, value)
}

func prepIOUringGetxattr(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/xattr.c:io_getxattr_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	if sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	path, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.Addr3()))
	if err != nil {
		return err
	}
	name, err := copyInIOUringXattrName(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	req.SetArgs(&getxattrArgs{
		Path:      path,
		Name:      name,
		ValueAddr: hostarch.Addr(sqe.OffOrAddrOrCmdOp),
		Size:      min(sqe.Len, linux.XATTR_SIZE_MAX),
	})
	return nil
}

func issueIOUringGetxattr(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*getxattrArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	k := kernel.KernelFromContext(ic.Ctx)
	creds := auth.CredentialsFromContext(ic.Ctx)
	if k == nil || creds == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	pop, err := getIOUringPathOperation(ic, req, linux.AT_FDCWD, fspath.Parse(args.Path), disallowEmptyPath, followFinalSymlink, 0)
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer pop.Release(ic.Ctx)

	value, err := k.VFS().GetXattrAt(ic.Ctx, creds, &pop.pop, &vfs.GetXattrOptions{
		Name: args.Name,
		Size: uint64(args.Size),
	})
	if err != nil {
		return iouring.Result{Err: err}
	}
	return copyOutIOUringXattrValue(ic, req, args.ValueAddr, args.Size, value)
}
