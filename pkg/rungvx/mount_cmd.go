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

package rungvx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/gvx/control"
)

func init() {
	register(command{
		name:    "mount",
		summary: "Manage runtime mounts of a running sandbox (ls, add, remount, rm, serve).",
		usage:   []string{"rungvx mount <ls|add|remount|rm|serve> -S <socket>|-n <name> [flags] [args...]"},
		run:     mountGroupSubcommand,
	})
}

func mountGroupSubcommand(ctx context.Context, args []string, streams cliIO) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		w := streams.stdout
		code := 0
		if len(args) == 0 {
			w = streams.stderr
			code = 2
		}
		_, _ = fmt.Fprintln(w, "Usage: rungvx mount <ls|add|remount|rm|serve> -S <socket>|-n <name> [flags] [args...]")
		return code
	}
	switch args[0] {
	case "ls", "list":
		return mountListSubcommand(ctx, args[1:], streams.stdout, streams.stderr)
	case "add":
		return mountAddSubcommand(ctx, args[1:], streams.stdout, streams.stderr)
	case "remount":
		return mountRemountSubcommand(ctx, args[1:], streams.stdout, streams.stderr)
	case "rm", "remove":
		return mountRemoveSubcommand(ctx, args[1:], streams.stdout, streams.stderr)
	case "serve":
		return mountServeSubcommand(ctx, args[1:], streams)
	default:
		return controlUsageError(streams.stderr, "mount", "unknown subcommand %q (want ls, add, remount, rm, or serve)", args[0])
	}
}

func mountListSubcommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const cmdName = "mount ls"
	fs := newImageFlagSet(cmdName, stderr)
	target := addControlFlags(fs, 10*time.Second)
	var quiet bool
	var format string
	registerAlias([]string{"q", "quiet"}, func(n string) {
		fs.BoolVar(&quiet, n, false, "Print only mount target paths")
	})
	registerAlias([]string{"f", "format"}, func(n string) {
		fs.StringVar(&format, n, "", "Format output using table (default), json, or a Go template")
	})
	if code, stop := parseImageFlags(fs, args); stop {
		return code
	}
	if fs.NArg() > 0 {
		return controlUsageError(stderr, cmdName, "unexpected argument %q", fs.Arg(0))
	}

	client, err := target.dial(ctx, "")
	if err != nil {
		return controlFail(stderr, cmdName, err)
	}
	defer client.Close()
	callCtx, cancel := target.callContext(ctx)
	defer cancel()

	var resp control.MountListResponse
	if err := client.Call(callCtx, control.MethodMountList, nil, &resp); err != nil {
		return controlFail(stderr, cmdName, err)
	}
	if quiet {
		for _, m := range resp.Mounts {
			_, _ = fmt.Fprintln(stdout, m.Target)
		}
		return 0
	}
	usageErr, writeErr := renderListFormat(stdout, format, resp.Mounts, func(w io.Writer) error {
		tw := tabwriter.NewWriter(w, 10, 1, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "TARGET\tTYPE\tMODE\tSOURCE")
		for _, m := range resp.Mounts {
			mode := "rw"
			if m.ReadOnly {
				mode = "ro"
			}
			if m.NoAtime {
				mode += ",noatime"
			}
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", m.Target, m.Type, mode, m.Source)
		}
		return tw.Flush()
	})
	if usageErr != nil {
		return controlUsageError(stderr, cmdName, "%v", usageErr)
	}
	if writeErr != nil {
		return controlFail(stderr, cmdName, writeErr)
	}
	return 0
}

func mountAddSubcommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const cmdName = "mount add"
	fs := newImageFlagSet(cmdName, stderr)
	target := addControlFlags(fs, 10*time.Second)

	var mountType, src, dst, sizeStr, cacheDir, volumeDir string
	var readOnly, noAtime bool
	fs.StringVar(&mountType, "type", "", "Mount type: tmpfs, volume, or bind")
	registerAlias([]string{"src", "source"}, func(n string) {
		fs.StringVar(&src, n, "", "Source host directory, named volume, or .ext4 image path")
	})
	registerAlias([]string{"dst", "target"}, func(n string) {
		fs.StringVar(&dst, n, "", "Guest mount destination path")
	})
	registerAlias([]string{"ro", "readonly"}, func(n string) {
		fs.BoolVar(&readOnly, n, false, "Mount read-only")
	})
	fs.BoolVar(&noAtime, "noatime", false, "Mount an ext4lite volume with MS_NOATIME")
	registerAlias([]string{"size", "tmpfs-size"}, func(n string) {
		fs.StringVar(&sizeStr, n, "", "Maximum tmpfs size (e.g. 64m)")
	})
	fs.StringVar(&cacheDir, "cache-dir", "", "Override cache parent directory (uses DIR/volumes; otherwise GVX_VOLUME_DIR or platform data dir)")
	fs.StringVar(&volumeDir, "volume-dir", "", volumeDirFlagUsage)

	if code, stop := parseImageFlags(fs, args); stop {
		return code
	}
	if fs.NArg() > 0 {
		return controlUsageError(stderr, cmdName, "unexpected argument %q", fs.Arg(0))
	}

	kind := strings.ToLower(strings.TrimSpace(mountType))
	dst = strings.TrimSpace(dst)
	src = strings.TrimSpace(src)
	if kind == "" || dst == "" {
		return controlUsageError(stderr, cmdName, "specify --type=<tmpfs|volume|bind> and --dst=<guest-path>")
	}
	if noAtime && kind != "volume" {
		return controlUsageError(stderr, cmdName, "--noatime requires --type=volume")
	}

	req := control.MountAddRequest{
		Type:     kind,
		Source:   src,
		Target:   dst,
		ReadOnly: readOnly,
		NoAtime:  noAtime,
	}
	if strings.TrimSpace(sizeStr) != "" {
		tmpMnt, err := gvx.ParseTmpfs("/x:size=" + strings.TrimSpace(sizeStr))
		if err != nil {
			return controlUsageError(stderr, cmdName, "--size: %v", err)
		}
		req.TmpfsSizeBytes = tmpMnt.TmpfsSizeBytes
	}

	client, err := target.dial(ctx, "")
	if err != nil {
		return controlFail(stderr, cmdName, err)
	}
	defer client.Close()

	var sendFDs []int
	var attachFile *os.File
	switch kind {
	case "volume":
		if src == "" {
			return controlUsageError(stderr, cmdName, "--type=volume requires --src=<volume-name-or-.ext4-path>")
		}
		if runtime.GOOS == "windows" {
			return controlFail(stderr, cmdName, control.NewError(control.CodeUnsupported, "volume FD attach via SCM_RIGHTS is unsupported on Windows; use `rungvx mount serve` instead"))
		}
		volPath := src
		if !strings.ContainsAny(src, `/\`) && !strings.HasSuffix(strings.ToLower(src), ".ext4") {
			volDir, err := gvx.VolumeStore{OCICacheDir: cacheDir, VolumeDir: volumeDir}.Dir()
			if err != nil {
				return controlFail(stderr, cmdName, err)
			}
			volPath = filepath.Join(volDir, src+".ext4")
		}
		flags := os.O_RDWR
		if readOnly {
			flags = os.O_RDONLY
		}
		f, err := os.OpenFile(volPath, flags, 0)
		if err != nil {
			return controlFail(stderr, cmdName, fmt.Errorf("open volume %q: %w", volPath, err))
		}
		attachFile = f
		defer attachFile.Close()
		sendFDs = []int{int(f.Fd())}

	case "bind":
		if src == "" {
			return controlUsageError(stderr, cmdName, "--type=bind requires --src=<host-path>")
		}
		if runtime.GOOS != "windows" && client.Network() == "unix" && client.HasCapability(control.CapMountBindAttach) {
			dirFile, leafName, realPath, err := openBindAttachFD(src)
			if err != nil {
				return controlFail(stderr, cmdName, err)
			}
			attachFile = dirFile
			defer attachFile.Close()
			req.Source = realPath
			req.SingleFileName = leafName
			tok, err := gvx.IssueBindAttachToken(realPath, readOnly)
			if err != nil {
				return controlFail(stderr, cmdName, fmt.Errorf("issue bind attach token: %w", err))
			}
			req.SandboxToken = tok
			sendFDs = []int{int(dirFile.Fd())}
		}
	}

	callCtx, cancel := target.callContext(ctx)
	defer cancel()

	var info control.MountInfo
	if err := client.Call(callCtx, control.MethodMountAdd, req, &info, sendFDs...); err != nil {
		return controlFail(stderr, cmdName, err)
	}
	mode := "rw"
	if info.ReadOnly {
		mode = "ro"
	}
	if info.NoAtime {
		mode += ",noatime"
	}
	_, _ = fmt.Fprintf(stdout, "mounted %s (%s, %s)\n", info.Target, info.Type, mode)
	return 0
}

// openBindAttachFD opens a POSIX directory descriptor for hostPath (or its
// parent directory plus stored leaf name when hostPath is a regular file) for
// SCM_RIGHTS bind attachment.
func openBindAttachFD(hostPath string) (dirFile *os.File, leafName, realPath string, err error) {
	abs, err := filepath.Abs(hostPath)
	if err != nil {
		return nil, "", "", fmt.Errorf("resolve bind source %q: %w", hostPath, err)
	}
	realPath, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, "", "", fmt.Errorf("resolve bind source %q: %w", abs, err)
	}
	if filepath.Dir(realPath) == realPath {
		return nil, "", "", fmt.Errorf("refusing to bind-mount filesystem root %q", realPath)
	}
	st, err := os.Stat(realPath)
	if err != nil {
		return nil, "", "", fmt.Errorf("stat bind source %q: %w", realPath, err)
	}
	pinDir := realPath
	switch {
	case st.IsDir():
	case st.Mode().IsRegular():
		pinDir = filepath.Dir(realPath)
		leafName = filepath.Base(realPath)
		if entries, rerr := os.ReadDir(pinDir); rerr == nil {
			fold := ""
			for _, e := range entries {
				if e.Name() == leafName {
					fold = e.Name()
					break
				}
				if fold == "" && strings.EqualFold(e.Name(), leafName) {
					fold = e.Name()
				}
			}
			if fold != "" {
				leafName = fold
			}
		}
		realPath = filepath.Join(pinDir, leafName)
	default:
		return nil, "", "", fmt.Errorf("bind source %q must be a directory or regular file", realPath)
	}
	root, err := os.OpenRoot(pinDir)
	if err != nil {
		return nil, "", "", fmt.Errorf("open bind root %q: %w", pinDir, err)
	}
	dirFile, err = root.Open(".")
	_ = root.Close()
	if err != nil {
		return nil, "", "", fmt.Errorf("pin bind directory %q: %w", pinDir, err)
	}
	return dirFile, leafName, realPath, nil
}

func mountRemountSubcommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const cmdName = "mount remount"
	fs := newImageFlagSet(cmdName, stderr)
	target := addControlFlags(fs, 10*time.Second)
	var ro, rw bool
	registerAlias([]string{"ro", "readonly"}, func(n string) {
		fs.BoolVar(&ro, n, false, "Remount read-only")
	})
	fs.BoolVar(&rw, "rw", false, "Remount read-write")
	if code, stop := parseImageFlags(fs, args); stop {
		return code
	}
	if ro == rw {
		return controlUsageError(stderr, cmdName, "specify exactly one of --ro or --rw")
	}
	if fs.NArg() != 1 {
		return controlUsageError(stderr, cmdName, "specify exactly one TARGET mount path")
	}

	client, err := target.dial(ctx, "")
	if err != nil {
		return controlFail(stderr, cmdName, err)
	}
	defer client.Close()
	callCtx, cancel := target.callContext(ctx)
	defer cancel()

	var info control.MountInfo
	if err := client.Call(callCtx, control.MethodMountRemount, control.MountRemountRequest{
		Target:   fs.Arg(0),
		ReadOnly: ro,
	}, &info); err != nil {
		return controlFail(stderr, cmdName, err)
	}
	mode := "rw"
	if info.ReadOnly {
		mode = "ro"
	}
	_, _ = fmt.Fprintf(stdout, "remounted %s (%s)\n", info.Target, mode)
	return 0
}

func mountRemoveSubcommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const cmdName = "mount rm"
	fs := newImageFlagSet(cmdName, stderr)
	target := addControlFlags(fs, 10*time.Second)
	var detach bool
	registerAlias([]string{"l", "detach"}, func(n string) {
		fs.BoolVar(&detach, n, false, "Lazy unmount (MNT_DETACH)")
	})
	if code, stop := parseImageFlags(fs, args); stop {
		return code
	}
	if fs.NArg() == 0 {
		return controlUsageError(stderr, cmdName, "specify at least one TARGET mount path")
	}

	client, err := target.dial(ctx, "")
	if err != nil {
		return controlFail(stderr, cmdName, err)
	}
	defer client.Close()
	callCtx, cancel := target.callContext(ctx)
	defer cancel()

	for _, dst := range fs.Args() {
		if err := client.Call(callCtx, control.MethodMountRemove, control.MountRemoveRequest{
			Target: dst,
			Detach: detach,
		}, nil); err != nil {
			return controlFail(stderr, cmdName, err)
		}
		_, _ = fmt.Fprintf(stdout, "unmounted %s\n", dst)
	}
	return 0
}

func parseServeMountSpec(raw string) (hostDir, guestTarget string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("empty mount specification (want HOST_PATH:GUEST_PATH)")
	}
	searchStart := 0
	if hasWindowsDrivePrefix(s) {
		searchStart = 2
	}
	idx := strings.IndexByte(s[searchStart:], ':')
	if idx < 0 {
		return "", "", fmt.Errorf("invalid mount spec %q (want HOST_PATH:GUEST_PATH)", raw)
	}
	split := searchStart + idx
	hostDir = strings.TrimSpace(s[:split])
	guestTarget = strings.TrimSpace(s[split+1:])
	if hostDir == "" || guestTarget == "" {
		return "", "", fmt.Errorf("invalid mount spec %q (want HOST_PATH:GUEST_PATH)", raw)
	}
	return hostDir, guestTarget, nil
}

func openRPCFSServeRoot(absHost string) (root *os.Root, singleFile bool, leafName string, err error) {
	fi, err := os.Stat(absHost)
	if err != nil {
		return nil, false, "", fmt.Errorf("open host path %q: %w", absHost, err)
	}
	if fi.IsDir() {
		root, err := os.OpenRoot(absHost)
		if err != nil {
			return nil, false, "", fmt.Errorf("open host directory %q: %w", absHost, err)
		}
		return root, false, "", nil
	}
	if !fi.Mode().IsRegular() {
		return nil, false, "", fmt.Errorf("open host path %q: must be a directory or regular file", absHost)
	}
	resolved, err := filepath.EvalSymlinks(absHost)
	if err != nil {
		return nil, false, "", fmt.Errorf("resolve host file %q: %w", absHost, err)
	}
	parentDir := filepath.Dir(resolved)
	leafName = filepath.Base(resolved)
	root, err = os.OpenRoot(parentDir)
	if err != nil {
		return nil, false, "", fmt.Errorf("open host parent directory %q: %w", parentDir, err)
	}
	return root, true, leafName, nil
}

func sendRPCFSResponse(ctx context.Context, stream *control.Stream, resp control.RPCFSResponse) error {
	err := stream.SendEvent(ctx, "rpcfs.resp", resp)
	if err == nil {
		return nil
	}
	if errors.Is(err, control.ErrFrameTooLarge) {
		return stream.SendEvent(ctx, "rpcfs.resp", control.RPCFSResponse{
			ID:    resp.ID,
			Errno: control.LinuxEIO,
			Error: "response exceeds max_frame_bytes",
		})
	}
	return err
}

var (
	errRPCFSStdinClosed = errors.New("mount serve stdin closed")
	errRPCFSStdinRead   = errors.New("read stdin")
)

func mountServeSubcommand(ctx context.Context, args []string, streams cliIO) int {
	const cmdName = "mount serve"
	stdout, stderr := streams.stdout, streams.stderr
	fs := newImageFlagSet(cmdName, stderr)
	target := addControlFlags(fs, 0)
	var readOnly bool
	registerAlias([]string{"ro", "readonly"}, func(n string) {
		fs.BoolVar(&readOnly, n, false, "Serve the host path read-only")
	})
	exitOnStdinClose := fs.Bool("exit-on-stdin-close", false, "Stop serving the mount when standard input closes")
	var owner rpcfsOwner
	fs.Func("uid", "Guest user `ID` that owns all entries (default 0)", parseUint32(&owner.uid, 10, maxGuestID))
	fs.Func("gid", "Guest group `ID` of all entries (default 0)", parseUint32(&owner.gid, 10, maxGuestID))
	fs.Func("umask", "Give all entries the permission bits 0777 without the bits of this octal `MASK` (default: the bits of the host)", func(s string) error {
		owner.umask = new(uint32)
		return parseUint32(owner.umask, 8, 0o777)(s)
	})
	if code, stop := parseImageFlags(fs, args); stop {
		return code
	}
	hostPath, guestTarget := fs.Arg(0), fs.Arg(1)
	var err error
	switch fs.NArg() {
	case 1:
		if hostPath, guestTarget, err = parseServeMountSpec(hostPath); err != nil {
			return controlUsageError(stderr, cmdName, "%v", err)
		}
	case 2:
		if hostPath == "" || guestTarget == "" {
			return controlUsageError(stderr, cmdName, "HOST_PATH and GUEST_PATH must not be empty")
		}
	default:
		return controlUsageError(stderr, cmdName, "specify HOST_PATH:GUEST_PATH, or HOST_PATH and GUEST_PATH")
	}
	absHost, err := filepath.Abs(hostPath)
	if err != nil {
		return controlFail(stderr, cmdName, err)
	}
	root, singleFile, leafName, err := openRPCFSServeRoot(absHost)
	if err != nil {
		return controlFail(stderr, cmdName, err)
	}
	defer root.Close()

	if *exitOnStdinClose {
		var cancel context.CancelCauseFunc
		ctx, cancel = context.WithCancelCause(ctx)
		defer cancel(nil)
		if streams.stdin == nil {
			cancel(errRPCFSStdinClosed)
		} else {
			go func() {
				var b [4096]byte
				for ctx.Err() == nil {
					_, err := streams.stdin.Read(b[:])
					switch {
					case err == nil:
						continue
					case errors.Is(err, io.EOF), errors.Is(err, os.ErrClosed), errors.Is(err, io.ErrClosedPipe):
						cancel(errRPCFSStdinClosed)
					default:
						cancel(fmt.Errorf("%w: %w", errRPCFSStdinRead, err))
					}
					return
				}
			}()
		}
	}
	exit := func(err error) int {
		if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, control.ErrConnClosed) || errors.Is(err, net.ErrClosed) {
			cause := context.Cause(ctx)
			if cause == errRPCFSStdinClosed {
				return 0
			}
			if errors.Is(cause, errRPCFSStdinRead) {
				err = cause
			}
		}
		if err != nil {
			return controlFail(stderr, cmdName, err)
		}
		return 0
	}

	client, err := target.dial(ctx, "")
	if err != nil {
		return exit(err)
	}
	defer client.Close()
	// This command owns the connection. Closing it interrupts blocked writes.
	stopClientClose := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stopClientClose()

	cfg := rpcfsServeConfig{
		root:       root,
		singleFile: singleFile,
		leafName:   leafName,
		readOnly:   readOnly,
		owner:      owner,
	}
	req := control.MountServeRequest{
		Target:     guestTarget,
		ReadOnly:   readOnly,
		Label:      absHost,
		SingleFile: singleFile,
	}
	if client.HasFeature(control.FeatureRPCFSRootAttrs) {
		e, err := cfg.stat(".")
		if err != nil {
			return exit(fmt.Errorf("stat host mount root: %w", err))
		}
		req.RootAttrs = &control.RPCFSRootAttrs{Mode: e.Mode, UID: e.UID, GID: e.GID}
	} else if owner.uid != 0 || owner.gid != 0 || owner.umask != nil {
		return exit(control.NewError(control.CodeUnsupported, "control server does not support mount root ownership and permissions"))
	}
	if err := ctx.Err(); err != nil {
		return exit(err)
	}
	stream, err := client.OpenStream(ctx, control.MethodMountServe, req)
	if err != nil {
		return exit(err)
	}

	var resp control.MountServeResponse
	if err := stream.WaitResponse(ctx, &resp); err != nil {
		return exit(err)
	}
	if err := ctx.Err(); err != nil {
		return exit(err)
	}
	mode := "rw"
	if readOnly {
		mode = "ro"
	}
	_, _ = fmt.Fprintf(stdout, "Serving %s at %s (%s)\n", absHost, resp.Target, mode)

	maxFrameBytes := client.MaxFrameBytes()
	if maxFrameBytes <= 0 {
		maxFrameBytes = control.DefaultMaxFrameBytes
	}
	overhead := min(4096, maxFrameBytes/4)
	// Bound raw read payload so base64 + JSON envelope stays below max_frame_bytes.
	cfg.maxReadBytes = int64(max(512, ((maxFrameBytes-overhead)*3)/4))
	cfg.maxEventBytes = max(512, maxFrameBytes-overhead)

	serveCtx, serveCancel := context.WithCancel(ctx)
	defer serveCancel()

	cfg.watcher = newRPCFSHostWatcher(root, singleFile, leafName, defaultRPCFSWatchInterval, defaultRPCFSMaxWatches, func(ev control.RPCFSNotifyEvent) {
		_ = stream.SendEvent(serveCtx, "rpcfs.notify", ev)
	})
	defer cfg.watcher.Close()
	cfg.written = newWrittenFiles()

	workerLimit := min(max(runtime.GOMAXPROCS(0), 4), 16)
	sem := make(chan struct{}, workerLimit)
	var (
		wg        sync.WaitGroup
		sendErrMu sync.Mutex
		sendErr   error
	)
	recordSendErr := func(err error) {
		if err == nil || serveCtx.Err() != nil {
			return
		}
		sendErrMu.Lock()
		if sendErr == nil {
			sendErr = err
		}
		sendErrMu.Unlock()
		serveCancel()
	}

	var recvErr error
	for {
		ev, err := stream.RecvEvent(serveCtx)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) && ctx.Err() == nil {
				recvErr = err
			}
			break
		}
		if ev.Type == "rpcfs.detached" {
			_, _ = fmt.Fprintf(stdout, "Detached %s (sandbox checkpointed)\n", resp.Target)
			break
		}
		if ev.Type != "rpcfs.req" {
			continue
		}
		var req control.RPCFSRequest
		if err := json.Unmarshal(ev.Data, &req); err != nil {
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-serveCtx.Done():
		}
		if serveCtx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(r control.RPCFSRequest) {
			defer wg.Done()
			defer func() { <-sem }()
			rpcResp := serveRPCFSRequestWithConfig(cfg, r)
			if err := sendRPCFSResponse(serveCtx, stream, rpcResp); err != nil {
				recordSendErr(err)
			}
		}(req)
	}
	serveCancel()
	_ = client.Close()
	wg.Wait()

	sendErrMu.Lock()
	sErr := sendErr
	sendErrMu.Unlock()
	if sErr != nil {
		return exit(sErr)
	}
	return exit(recvErr)
}

func cleanRPCFSRelPath(raw string) (string, bool) {
	if strings.ContainsRune(raw, 0) {
		return "", false
	}
	norm := strings.ReplaceAll(raw, `\`, "/")
	if hasWindowsDriveDesignator(norm) {
		return "", false
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", false
		}
	}
	p := path.Clean("/" + norm)
	rel := strings.TrimPrefix(p, "/")
	if rel == "" {
		return ".", true
	}
	return rel, true
}

func lstatRegularInRoot(root *os.Root, rel string) int {
	fi, err := root.Lstat(rel)
	if err != nil {
		return control.HostErrorToLinuxErrno(err)
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return control.LinuxELOOP
	case fi.IsDir():
		return control.LinuxEISDIR
	case !fi.Mode().IsRegular():
		return control.LinuxEOPNOTSUPP
	default:
		return 0
	}
}

// writtenFiles remembers the regular files that the guest writes, so the next write of a file needs no Lstat.
// Lstat opens the file for reading. After each change, a virus scanner on Windows then reads the file first,
// and this takes several milliseconds. A FIFO can block at its open for writing, so other systems do not use it.
type writtenFiles struct {
	mu    sync.Mutex
	files map[string]os.FileInfo // by path
}

func newWrittenFiles() *writtenFiles {
	if runtime.GOOS != "windows" {
		return nil
	}
	return new(writtenFiles)
}

// maxWrittenFiles limits the memory of writtenFiles.
const maxWrittenFiles = 64

// open opens the regular file rel for writing, or it returns a Linux errno. It follows no symlink in the last
// part of rel, unless the symlink leads to the file that rel named at the last write.
func (w *writtenFiles) open(root *os.Root, rel string) (*os.File, int) {
	if known := w.get(rel); known != nil {
		if f, err := root.OpenFile(rel, os.O_WRONLY, 0); err == nil {
			if fi, err := f.Stat(); err == nil && os.SameFile(known, fi) {
				return f, 0
			}
			_ = f.Close()
		}
	}
	if errno := lstatRegularInRoot(root, rel); errno != 0 {
		return nil, errno
	}
	f, err := root.OpenFile(rel, os.O_WRONLY, 0)
	if err != nil {
		return nil, control.HostErrorToLinuxErrno(err)
	}
	w.put(rel, f)
	return f, 0
}

func (w *writtenFiles) get(rel string) os.FileInfo {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.files[rel]
}

// put remembers the open file f of rel.
func (w *writtenFiles) put(rel string, f *os.File) {
	if w == nil {
		return
	}
	fi, err := f.Stat()
	if err != nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.files == nil || len(w.files) >= maxWrittenFiles {
		w.files = make(map[string]os.FileInfo)
	}
	w.files[rel] = fi
}

func rpcfsRelDepth(rel string) int {
	if rel == "." || rel == "" {
		return 0
	}
	return len(strings.Split(rel, "/"))
}

// verifySubtreeSymlinksAtDest verifies that moving srcRel to dstRel does not
// cause any symlink inside srcRel (either srcRel itself or any descendant) to
// escape root at its new shallower depth.
func verifySubtreeSymlinksAtDest(root *os.Root, srcRel, dstRel string) error {
	fi, err := root.Lstat(srcRel)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		target, err := root.Readlink(srcRel)
		if err != nil {
			return err
		}
		return validateSafeSymlinkTarget(dstRel, target)
	}
	if !fi.IsDir() {
		return nil
	}
	f, err := root.Open(srcRel)
	if err != nil {
		return err
	}
	des, err := f.ReadDir(-1)
	_ = f.Close()
	if err != nil {
		return err
	}
	for _, de := range des {
		childSrc := path.Join(srcRel, de.Name())
		childDst := path.Join(dstRel, de.Name())
		if err := verifySubtreeSymlinksAtDest(root, childSrc, childDst); err != nil {
			return err
		}
	}
	return nil
}

func stablePathIno(rel string) uint64 {
	if rel == "." || rel == "" {
		return 1
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(rel))
	v := h.Sum64()
	if v <= 1 {
		return 2
	}
	return v
}

func osModeToLinuxMode(m os.FileMode) uint32 {
	return osModeToLinuxModeForOS(runtime.GOOS, m)
}

func osModeToLinuxModeForOS(goos string, m os.FileMode) uint32 {
	perm := uint32(m.Perm())
	if goos == "windows" && m&os.ModeSymlink == 0 {
		if perm&0o200 != 0 {
			perm = 0o755
		} else {
			perm = 0o555
		}
	}
	if m&os.ModeSetuid != 0 {
		perm |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		perm |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		perm |= 0o1000
	}
	switch {
	case m.IsDir():
		return control.LinuxSIFDIR | perm
	case m&os.ModeSymlink != 0:
		return control.LinuxSIFLNK | perm
	default:
		return control.LinuxSIFREG | perm
	}
}

func entryFromFileInfo(rel, name string, fi os.FileInfo, root *os.Root) control.RPCFSEntry {
	nlink := uint32(1)
	if fi.IsDir() {
		nlink = 2
	}
	var linkTarget string
	if fi.Mode()&os.ModeSymlink != 0 && root != nil {
		if target, err := root.Readlink(rel); err == nil {
			linkTarget = target
		}
	}
	mtime := fi.ModTime().UnixNano()
	return control.RPCFSEntry{
		Name:       name,
		Ino:        stablePathIno(rel),
		Mode:       osModeToLinuxMode(fi.Mode()),
		Size:       fi.Size(),
		Nlink:      nlink,
		AtimeNS:    mtime,
		MtimeNS:    mtime,
		CtimeNS:    mtime,
		LinkTarget: linkTarget,
	}
}

type rpcfsServeConfig struct {
	root          *os.Root
	singleFile    bool
	leafName      string
	readOnly      bool
	maxReadBytes  int64
	maxEventBytes int
	watcher       *rpcfsHostWatcher
	owner         rpcfsOwner
	written       *writtenFiles // nil verifies the path before each write
}

// entry describes one host file for the guest.
func (cfg rpcfsServeConfig) entry(rel, name string, fi os.FileInfo, root *os.Root) control.RPCFSEntry {
	e := entryFromFileInfo(rel, name, fi, root)
	cfg.owner.apply(&e)
	return e
}

func (cfg rpcfsServeConfig) stat(rel string) (control.RPCFSEntry, error) {
	hostRel := rel
	if cfg.singleFile {
		hostRel = cfg.leafName
	}
	fi, err := cfg.root.Lstat(hostRel)
	if err != nil {
		return control.RPCFSEntry{}, err
	}
	if cfg.singleFile {
		e := cfg.entry(hostRel, "", fi, nil)
		e.Ino = 1
		return e, nil
	}
	return cfg.entry(rel, path.Base(rel), fi, cfg.root), nil
}

// maxGuestID is the largest user or group ID. Linux uses the next number for "no change".
const maxGuestID = 1<<32 - 2

// rpcfsOwner is the owner that the guest sees for all entries. The host files stay unchanged.
type rpcfsOwner struct {
	uid, gid uint32
	umask    *uint32 // nil keeps the permission bits of the host
}

func (o rpcfsOwner) apply(e *control.RPCFSEntry) {
	e.UID, e.GID = o.uid, o.gid
	if o.umask == nil || e.Mode&control.LinuxSIFMT == control.LinuxSIFLNK {
		return
	}
	perm := 0o777 &^ *o.umask
	if e.Mode&0o222 == 0 && (runtime.GOOS != "windows" || e.Mode&control.LinuxSIFMT != control.LinuxSIFDIR) {
		// The host entry is read-only. Windows permits new files in a folder with this attribute.
		perm &^= 0o222
	}
	e.Mode = e.Mode&control.LinuxSIFMT | perm
}

// parseUint32 returns a flag function that stores a number from 0 to limit in p.
func parseUint32(p *uint32, base int, limit uint32) func(string) error {
	return func(s string) error {
		v, err := strconv.ParseUint(s, base, 32)
		if err != nil || uint32(v) > limit {
			return fmt.Errorf("want a number from 0 to %s in base %d", strconv.FormatUint(uint64(limit), base), base)
		}
		*p = uint32(v)
		return nil
	}
}

func serveRPCFSRequest(root *os.Root, readOnly bool, maxReadBytes int64, req control.RPCFSRequest) control.RPCFSResponse {
	return serveRPCFSRequestWithConfig(rpcfsServeConfig{
		root:          root,
		readOnly:      readOnly,
		maxReadBytes:  maxReadBytes,
		maxEventBytes: control.DefaultMaxFrameBytes - 4096,
	}, req)
}

func serveRPCFSRequestWithConfig(cfg rpcfsServeConfig, req control.RPCFSRequest) control.RPCFSResponse {
	resp := control.RPCFSResponse{ID: req.ID}
	rel, ok := cleanRPCFSRelPath(req.Path)
	if !ok {
		resp.Errno = control.LinuxEINVAL
		return resp
	}
	root := cfg.root
	readOnly := cfg.readOnly
	maxReadBytes := cfg.maxReadBytes
	if maxReadBytes <= 0 {
		maxReadBytes = 128 << 10
	}
	maxEventBytes := cfg.maxEventBytes
	if maxEventBytes <= 0 {
		maxEventBytes = control.DefaultMaxFrameBytes - 4096
	}

	hostRel := rel
	if cfg.singleFile {
		if rel != "." {
			resp.Errno = control.LinuxENOTDIR
			return resp
		}
		switch req.Op {
		case "readdir", "create", "mkdir", "symlink":
			resp.Errno = control.LinuxENOTDIR
			return resp
		case "unlink", "rmdir", "rename":
			resp.Errno = control.LinuxEBUSY
			return resp
		case "readlink":
			resp.Errno = control.LinuxEINVAL
			return resp
		}
		hostRel = cfg.leafName
	}

	beginMut := func(paths ...string) func() {
		if cfg.watcher == nil {
			return func() {}
		}
		targets := cfg.watcher.BeginMutation(paths...)
		return func() {
			cfg.watcher.EndMutation(targets)
		}
	}

	switch req.Op {
	case "stat":
		entry, err := cfg.stat(rel)
		if err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
			return resp
		}
		resp.Entry = &entry
		return resp

	case "readdir":
		if req.Offset < 0 {
			resp.Errno = control.LinuxEINVAL
			return resp
		}
		f, err := root.Open(hostRel)
		if err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
			return resp
		}
		des, err := f.ReadDir(-1)
		_ = f.Close()
		if err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
			return resp
		}
		sortDirEntriesByName(des)
		if req.Offset >= int64(len(des)) {
			return resp
		}
		budget := maxEventBytes - 256
		if budget < 1024 {
			budget = 1024
		}
		var (
			entries []control.RPCFSEntry
			used    int
		)
		for i := int(req.Offset); i < len(des); i++ {
			de := des[i]
			childRel := de.Name()
			if rel != "." {
				childRel = rel + "/" + de.Name()
			}
			fi, err := root.Lstat(childRel)
			if err != nil {
				continue
			}
			entry := cfg.entry(childRel, de.Name(), fi, root)
			encoded, mErr := json.Marshal(entry)
			if mErr != nil {
				continue
			}
			entrySize := len(encoded) + 1
			if used+entrySize > budget {
				if len(entries) == 0 {
					resp.Errno = control.LinuxEIO
					resp.Error = "directory entry exceeds max_frame_bytes"
					return resp
				}
				resp.HasMore = true
				resp.NextOffset = int64(i)
				break
			}
			entries = append(entries, entry)
			used += entrySize
		}
		resp.Entries = entries
		return resp

	case "read":
		if req.Offset < 0 {
			resp.Errno = control.LinuxEINVAL
			return resp
		}
		if errno := lstatRegularInRoot(root, hostRel); errno != 0 {
			resp.Errno = errno
			return resp
		}
		length := req.Length
		if length <= 0 {
			return resp
		}
		if length > maxReadBytes {
			length = maxReadBytes
		}
		f, err := root.Open(hostRel)
		if err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
			return resp
		}
		buf := make([]byte, length)
		n, err := f.ReadAt(buf, req.Offset)
		_ = f.Close()
		if err != nil && !errors.Is(err, io.EOF) {
			resp.Errno = control.HostErrorToLinuxErrno(err)
			return resp
		}
		resp.Data = buf[:n]
		resp.EOF = errors.Is(err, io.EOF)
		return resp

	case "write":
		if readOnly {
			resp.Errno = control.LinuxEROFS
			return resp
		}
		if req.Offset < 0 {
			resp.Errno = control.LinuxEINVAL
			return resp
		}
		f, errno := cfg.written.open(root, hostRel)
		if errno != 0 {
			resp.Errno = errno
			return resp
		}
		defer beginMut(rel)()
		n, err := f.WriteAt(req.Data, req.Offset)
		closeErr := f.Close()
		if err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
			return resp
		}
		if closeErr != nil {
			resp.Errno = control.HostErrorToLinuxErrno(closeErr)
			return resp
		}
		resp.Written = int64(n)
		return resp

	case "create":
		if readOnly {
			resp.Errno = control.LinuxEROFS
			return resp
		}
		defer beginMut(rel)()
		perm := os.FileMode(req.Mode & 0o777)
		// Attempt exclusive creation first so symlinks and non-regular files
		// are never opened or truncated via os.Root's symlink resolution.
		f, err := root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_RDWR, perm)
		if err != nil {
			if !errors.Is(err, os.ErrExist) || req.Flags&control.LinuxOExcl != 0 {
				resp.Errno = control.HostErrorToLinuxErrno(err)
				return resp
			}
			if errno := lstatRegularInRoot(root, rel); errno != 0 {
				resp.Errno = errno
				return resp
			}
			openFlags := os.O_RDWR
			if req.Flags&control.LinuxOTrunc != 0 {
				openFlags |= os.O_TRUNC
			}
			f, err = root.OpenFile(rel, openFlags, perm)
			if err != nil {
				resp.Errno = control.HostErrorToLinuxErrno(err)
				return resp
			}
		}
		_ = f.Close()
		fi, err := root.Lstat(rel)
		if err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
			return resp
		}
		entry := cfg.entry(rel, path.Base(rel), fi, root)
		resp.Entry = &entry
		return resp

	case "mkdir":
		if readOnly {
			resp.Errno = control.LinuxEROFS
			return resp
		}
		defer beginMut(rel)()
		perm := os.FileMode(req.Mode & 0o777)
		if err := root.Mkdir(rel, perm); err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
			return resp
		}
		fi, err := root.Lstat(rel)
		if err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
			return resp
		}
		entry := cfg.entry(rel, path.Base(rel), fi, root)
		resp.Entry = &entry
		return resp

	case "unlink":
		if readOnly {
			resp.Errno = control.LinuxEROFS
			return resp
		}
		fi, err := root.Lstat(rel)
		if err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
			return resp
		}
		if fi.IsDir() {
			resp.Errno = control.LinuxEISDIR
			return resp
		}
		defer beginMut(rel)()
		if err := root.Remove(rel); err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
		}
		return resp

	case "rmdir":
		if readOnly {
			resp.Errno = control.LinuxEROFS
			return resp
		}
		fi, err := root.Lstat(rel)
		if err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
			return resp
		}
		if !fi.IsDir() {
			resp.Errno = control.LinuxENOTDIR
			return resp
		}
		defer beginMut(rel)()
		if err := root.Remove(rel); err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
		}
		return resp

	case "rename":
		if readOnly {
			resp.Errno = control.LinuxEROFS
			return resp
		}
		newRel, ok := cleanRPCFSRelPath(req.NewPath)
		if !ok {
			resp.Errno = control.LinuxEINVAL
			return resp
		}
		if err := verifyExistingAncestorsInRoot(root, path.Dir(rel)); err != nil {
			resp.Errno = control.LinuxEPERM
			return resp
		}
		if err := verifyExistingAncestorsInRoot(root, path.Dir(newRel)); err != nil {
			resp.Errno = control.LinuxEPERM
			return resp
		}
		if rpcfsRelDepth(newRel) < rpcfsRelDepth(rel) {
			if err := verifySubtreeSymlinksAtDest(root, rel, newRel); err != nil {
				if os.IsNotExist(err) {
					resp.Errno = control.LinuxENOENT
				} else {
					resp.Errno = control.LinuxEPERM
				}
				return resp
			}
		}
		defer beginMut(rel, newRel)()
		if err := root.Rename(rel, newRel); err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
		}
		return resp

	case "truncate":
		if readOnly {
			resp.Errno = control.LinuxEROFS
			return resp
		}
		if errno := lstatRegularInRoot(root, hostRel); errno != 0 {
			resp.Errno = errno
			return resp
		}
		defer beginMut(rel)()
		f, err := root.OpenFile(hostRel, os.O_WRONLY, 0)
		if err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
			return resp
		}
		err = f.Truncate(req.Size)
		closeErr := f.Close()
		if err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
		} else if closeErr != nil {
			resp.Errno = control.HostErrorToLinuxErrno(closeErr)
		}
		return resp

	case "chmod":
		if readOnly {
			resp.Errno = control.LinuxEROFS
			return resp
		}
		if cfg.singleFile {
			if errno := lstatRegularInRoot(root, hostRel); errno != 0 {
				resp.Errno = errno
				return resp
			}
		}
		defer beginMut(rel)()
		if err := root.Chmod(hostRel, os.FileMode(req.Mode&0o777)); err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
		}
		return resp

	case "utimens":
		if readOnly {
			resp.Errno = control.LinuxEROFS
			return resp
		}
		if cfg.singleFile {
			if errno := lstatRegularInRoot(root, hostRel); errno != 0 {
				resp.Errno = errno
				return resp
			}
		}
		var atime, mtime time.Time
		if req.SetAtime {
			atime = time.Unix(0, req.AtimeNS)
		}
		if req.SetMtime {
			mtime = time.Unix(0, req.MtimeNS)
		}
		defer beginMut(rel)()
		if err := root.Chtimes(hostRel, atime, mtime); err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
		}
		return resp

	case "readlink":
		target, err := root.Readlink(rel)
		if err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
			return resp
		}
		resp.Entry = &control.RPCFSEntry{LinkTarget: target}
		return resp

	case "symlink":
		if readOnly {
			resp.Errno = control.LinuxEROFS
			return resp
		}
		if err := validateSafeSymlinkTarget(rel, req.Target); err != nil {
			resp.Errno = control.LinuxEPERM
			return resp
		}
		// Reject any ".." segment in rpcfs symlinks so neither chained symlinks
		// nor later directory renames can ever escape the served host root.
		for _, seg := range strings.Split(req.Target, "/") {
			if seg == ".." {
				resp.Errno = control.LinuxEPERM
				return resp
			}
		}
		if err := verifyExistingAncestorsInRoot(root, path.Dir(rel)); err != nil {
			resp.Errno = control.LinuxEPERM
			return resp
		}
		defer beginMut(rel)()
		if err := root.Symlink(req.Target, rel); err != nil {
			resp.Errno = control.HostErrorToLinuxErrno(err)
		}
		return resp

	case "watch":
		if cfg.watcher == nil {
			resp.Errno = control.LinuxEOPNOTSUPP
			return resp
		}
		resp.Errno = cfg.watcher.Add(rel)
		return resp

	case "unwatch":
		if cfg.watcher != nil {
			cfg.watcher.Remove(rel)
		}
		return resp

	default:
		resp.Errno = control.LinuxEOPNOTSUPP
		return resp
	}
}
