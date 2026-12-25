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

//go:build windows

package gvx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"z.gfire.dev/gvx/pkg/gvx/helperhandles"
	"z.gfire.dev/gvx/pkg/hostlockdown"
)

const (
	helperDisableMaxPrivilege = 0x1
	helperLowIntegritySID     = "S-1-16-4096"
	// helperRestrictedProcessSDDL and helperRestrictedThreadSDDL revoke
	// implicit OWNER RIGHTS (WRITE_DAC/READ_CONTROL) and restrict non-SYSTEM
	// same-user OpenProcess/OpenThread access to SYNCHRONIZE (+ limited query
	// for process). The creator still receives full-access handles from
	// CreateProcessAsUser.
	helperRestrictedProcessSDDL = "D:P(A;;GA;;;SY)(A;;0x101000;;;OW)"
	helperRestrictedThreadSDDL  = "D:P(A;;GA;;;SY)(A;;0x100000;;;OW)"
	helperJobLimitFlags         = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION | windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
	helperJobUILimits           = windows.JOB_OBJECT_UILIMIT_HANDLES | windows.JOB_OBJECT_UILIMIT_READCLIPBOARD | windows.JOB_OBJECT_UILIMIT_WRITECLIPBOARD
)

// HelperKillExitCode is the exit code that Kill gives to a helper process. Wait
// reports a kill only when Kill ran and the exit code is this value.
const HelperKillExitCode = 0x4b494c4c

var (
	helperModKernel32             = windows.NewLazySystemDLL("kernel32.dll")
	helperModAdvapi32             = windows.NewLazySystemDLL("advapi32.dll")
	helperProcSetInfoJobObject    = helperModKernel32.NewProc("SetInformationJobObject")
	helperProcCreateRestrictedTok = helperModAdvapi32.NewProc("CreateRestrictedToken")

	// helperSpawnMu serializes the duplicate, spawn, and close sequence of
	// helper spawns in this process.
	helperSpawnMu sync.Mutex
)

// HelperProcess owns one Windows host worker process confined inside a
// dedicated Job Object with UI restrictions and a Low-integrity restricted
// token. Sentry retains PROCESS_DUP_HANDLE on the child handle; the child holds
// no handle to Sentry.
type HelperProcess struct {
	name string
	pid  int

	mu      sync.Mutex
	proc    windows.Handle
	job     windows.Handle
	closed  bool
	doneCh  chan struct{}
	waitErr error
	// killed is set before Kill ends the process. A helper that exits with
	// HelperKillExitCode by itself is not reported as killed.
	killed atomic.Bool
}

// helperFiles holds the files that a helper inherits.
type helperFiles struct {
	// extra are the files that helperhandles.Env lists, in order.
	extra []*os.File
	// std are the standard input, output, and error. An entry is nil when the
	// helper gets no handle for that stream.
	std [3]*os.File
}

// validateHelperFiles returns the files of spec. It refuses an entry that is
// not an open file, and a standard stream that is not an *os.File.
func validateHelperFiles(spec HelperSpec) (helperFiles, error) {
	for i, f := range spec.ExtraFiles {
		if err := requireOpenFile(f); err != nil {
			return helperFiles{}, fmt.Errorf("%w: helper %q ExtraFiles[%d] is not an open file: %w", ErrInvalidConfig, spec.Name, i, err)
		}
	}
	files := helperFiles{extra: spec.ExtraFiles}
	streams := [3]struct {
		name  string
		value any
	}{{"Stdin", spec.Stdin}, {"Stdout", spec.Stdout}, {"Stderr", spec.Stderr}}
	for i, s := range streams {
		if s.value == nil {
			continue
		}
		f, ok := s.value.(*os.File)
		if !ok {
			return helperFiles{}, fmt.Errorf("%w: helper %q %s must be an *os.File on Windows, not %T", ErrInvalidConfig, spec.Name, s.name, s.value)
		}
		if err := requireOpenFile(f); err != nil {
			return helperFiles{}, fmt.Errorf("%w: helper %q %s is not an open file: %w", ErrInvalidConfig, spec.Name, s.name, err)
		}
		files.std[i] = f
	}
	return files, nil
}

// requireOpenFile returns an error when f is nil or closed.
func requireOpenFile(f *os.File) error {
	if f == nil {
		return errors.New("nil file")
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	return raw.Control(func(uintptr) {})
}

func spawnHelperProcess(ctx context.Context, spec HelperSpec) (*HelperProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if spec.Path == "" {
		return nil, fmt.Errorf("%w: helper spec path is empty", ErrInvalidConfig)
	}
	files, err := validateHelperFiles(spec)
	if err != nil {
		return nil, err
	}

	procLockdownMu.RLock()
	defer procLockdownMu.RUnlock()
	if hostlockdown.IsLockedDown() {
		return nil, ErrLockdownActive
	}

	job, err := createHelperJob(spec)
	if err != nil {
		return nil, fmt.Errorf("gvx: create helper job for %q: %w", spec.Name, err)
	}
	keepJob := false
	defer func() {
		if !keepJob {
			_ = windows.CloseHandle(job)
		}
	}()

	tok, err := createHelperRestrictedToken()
	if err != nil {
		return nil, fmt.Errorf("gvx: create restricted token for helper %q: %w", spec.Name, err)
	}
	defer tok.Close()

	appName, err := windows.UTF16PtrFromString(spec.Path)
	if err != nil {
		return nil, fmt.Errorf("gvx: encode helper path %q: %w", spec.Path, err)
	}
	cmdArgs := make([]string, 0, 1+len(spec.Args))
	cmdArgs = append(cmdArgs, spec.Path)
	cmdArgs = append(cmdArgs, spec.Args...)
	cmdLine, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(cmdArgs))
	if err != nil {
		return nil, fmt.Errorf("gvx: encode helper command line: %w", err)
	}
	var dirPtr *uint16
	if spec.Dir != "" {
		dirPtr, err = windows.UTF16PtrFromString(spec.Dir)
		if err != nil {
			return nil, fmt.Errorf("gvx: encode helper dir %q: %w", spec.Dir, err)
		}
	}
	pi, err := createHelperProcess(tok, appName, cmdLine, dirPtr, spec.Env, files)
	if err != nil {
		return nil, fmt.Errorf("gvx: spawn helper %q (%s): %w", spec.Name, spec.Path, err)
	}

	if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		return nil, fmt.Errorf("gvx: AssignProcessToJobObject helper %q: %w", spec.Name, err)
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		return nil, fmt.Errorf("gvx: ResumeThread helper %q: %w", spec.Name, err)
	}
	_ = windows.CloseHandle(pi.Thread)

	keepJob = true
	hp := &HelperProcess{
		name:   spec.Name,
		pid:    int(pi.ProcessId),
		proc:   pi.Process,
		job:    job,
		doneCh: make(chan struct{}),
	}
	registerLiveHelperProcess(hp)
	go func(procHandle windows.Handle) {
		_, waitErr := windows.WaitForSingleObject(procHandle, windows.INFINITE)
		if waitErr != nil {
			hp.waitErr = waitErr
		} else {
			var code uint32
			if err := windows.GetExitCodeProcess(procHandle, &code); err != nil {
				hp.waitErr = err
			} else if code != 0 {
				hp.waitErr = &HelperExitError{Name: hp.name, Code: code, Killed: code == HelperKillExitCode && hp.killed.Load()}
			}
		}
		unregisterLiveHelperProcess(hp)
		close(hp.doneCh)
	}(pi.Process)
	return hp, nil
}

func buildRestrictedSecurityAttrs(procSDDL, threadSDDL string) (procSD, threadSD *windows.SECURITY_DESCRIPTOR, procSA, threadSA *windows.SecurityAttributes, err error) {
	procSD, err = windows.SecurityDescriptorFromString(procSDDL)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("build helper process security descriptor: %w", err)
	}
	threadSD, err = windows.SecurityDescriptorFromString(threadSDDL)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("build helper thread security descriptor: %w", err)
	}
	procSA = &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: procSD,
	}
	threadSA = &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: threadSD,
	}
	return procSD, threadSD, procSA, threadSA, nil
}

func applyRestrictedObjectDACL(handle windows.Handle, sd *windows.SECURITY_DESCRIPTOR) error {
	dacl, defaulted, err := sd.DACL()
	if err != nil {
		return err
	}
	if defaulted || dacl == nil {
		return errors.New("restricted security descriptor has no explicit DACL")
	}
	err = windows.SetSecurityInfo(
		handle,
		windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
	runtime.KeepAlive(sd)
	return err
}

func applyRestrictedProcessAndThreadDACL(pi windows.ProcessInformation, procSD, threadSD *windows.SECURITY_DESCRIPTOR) error {
	if err := applyRestrictedObjectDACL(pi.Process, procSD); err != nil {
		return fmt.Errorf("set helper process DACL: %w", err)
	}
	if err := applyRestrictedObjectDACL(pi.Thread, threadSD); err != nil {
		return fmt.Errorf("set helper thread DACL: %w", err)
	}
	return nil
}

// createHelperProcess starts the suspended helper. The child inherits the
// handles of files and no other handle. The handle list of the spawn is what
// keeps every other handle of this process from the child. The original files
// are not inheritable, so the parent duplicates each one as an inheritable
// handle and closes the duplicates after the spawn. A mutex serializes these
// steps for helper spawns in this process.
func createHelperProcess(tok windows.Token, appName, cmdLine, dirPtr *uint16, base []string, files helperFiles) (windows.ProcessInformation, error) {
	var pi windows.ProcessInformation
	procSD, threadSD, procSA, threadSA, err := buildRestrictedSecurityAttrs(helperRestrictedProcessSDDL, helperRestrictedThreadSDDL)
	if err != nil {
		return pi, err
	}

	helperSpawnMu.Lock()
	defer helperSpawnMu.Unlock()
	syscall.ForkLock.Lock()
	defer syscall.ForkLock.Unlock()

	extra := make([]windows.Handle, 0, len(files.extra))
	var std [3]windows.Handle
	defer func() {
		closeHandles(extra)
		closeHandles(std[:])
	}()
	for i, f := range files.extra {
		h, err := duplicateInheritable(f)
		if err != nil {
			return pi, fmt.Errorf("duplicate the handle of ExtraFiles[%d]: %w", i, err)
		}
		extra = append(extra, h)
	}
	names := [3]string{"Stdin", "Stdout", "Stderr"}
	for i, f := range files.std {
		if f == nil {
			continue
		}
		h, err := duplicateInheritable(f)
		if err != nil {
			return pi, fmt.Errorf("duplicate the handle of %s: %w", names[i], err)
		}
		std[i] = h
	}

	envSlice := base
	if envSlice == nil {
		envSlice = os.Environ()
	}
	envBlock, err := buildUTF16EnvBlock(helperEnv(envSlice, extra))
	if err != nil {
		return pi, err
	}
	var envPtr *uint16
	if len(envBlock) > 0 {
		envPtr = &envBlock[0]
	}

	// The child inherits the extra handles and the standard handles.
	inherit := append([]windows.Handle(nil), extra...)
	for _, h := range std {
		if h != 0 {
			inherit = append(inherit, h)
		}
	}

	var si windows.StartupInfoEx
	si.Cb = uint32(unsafe.Sizeof(si.StartupInfo))
	// Always set STARTF_USESTDHANDLES so nil standard streams pass zero handles
	// instead of inheriting parent or hidden-console handles.
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput, si.StdOutput, si.StdErr = std[0], std[1], std[2]
	flags := uint32(windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW | windows.CREATE_UNICODE_ENVIRONMENT)
	if len(inherit) > 0 {
		list, err := windows.NewProcThreadAttributeList(1)
		if err != nil {
			return pi, fmt.Errorf("create attribute list: %w", err)
		}
		defer list.Delete()
		if err := list.Update(
			windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
			unsafe.Pointer(&inherit[0]),
			uintptr(len(inherit))*unsafe.Sizeof(inherit[0]),
		); err != nil {
			return pi, fmt.Errorf("set handle list: %w", err)
		}
		si.ProcThreadAttributeList = list.List()
		si.Cb = uint32(unsafe.Sizeof(si))
		flags |= windows.EXTENDED_STARTUPINFO_PRESENT
	}
	err = windows.CreateProcessAsUser(
		tok,
		appName,
		cmdLine,
		procSA,
		threadSA,
		len(inherit) > 0,
		flags,
		envPtr,
		dirPtr,
		&si.StartupInfo,
		&pi,
	)
	runtime.KeepAlive(procSD)
	runtime.KeepAlive(threadSD)
	if err != nil {
		return pi, fmt.Errorf("CreateProcessAsUser: %w", err)
	}
	if err := applyRestrictedProcessAndThreadDACL(pi, procSD, threadSD); err != nil {
		_ = windows.TerminateProcess(pi.Process, HelperKillExitCode)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		return windows.ProcessInformation{}, err
	}
	return pi, nil
}

// duplicateInheritable returns an inheritable duplicate of the handle of f.
func duplicateInheritable(f *os.File) (windows.Handle, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return 0, err
	}
	self := windows.CurrentProcess()
	var dup windows.Handle
	var dupErr error
	ctlErr := raw.Control(func(fd uintptr) {
		dupErr = windows.DuplicateHandle(self, windows.Handle(fd), self, &dup, 0, true, windows.DUPLICATE_SAME_ACCESS)
	})
	if err := errors.Join(ctlErr, dupErr); err != nil {
		return 0, err
	}
	return dup, nil
}

// closeHandles closes each handle that is not zero.
func closeHandles(handles []windows.Handle) {
	for _, h := range handles {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
	}
}

// helperEnv returns base without any entry of helperhandles.Env, plus the
// entry for handles when the list is not empty. A stale entry from the
// environment of the parent must not reach the child.
func helperEnv(base []string, handles []windows.Handle) []string {
	env := make([]string, 0, len(base)+1)
	for _, kv := range base {
		if name, _, _ := strings.Cut(kv, "="); strings.EqualFold(name, helperhandles.Env) {
			continue
		}
		env = append(env, kv)
	}
	if len(handles) == 0 {
		return env
	}
	values := make([]uintptr, len(handles))
	for i, h := range handles {
		values[i] = uintptr(h)
	}
	return append(env, helperhandles.Env+"="+helperhandles.Format(values))
}

func createHelperJob(spec HelperSpec) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = helperJobLimitFlags
	maxProcs := spec.MaxProcesses
	if maxProcs == 0 {
		maxProcs = 1
	}
	limits.BasicLimitInformation.ActiveProcessLimit = maxProcs
	if spec.MemoryLimitBytes > 0 {
		limits.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_JOB_MEMORY
		limits.JobMemoryLimit = uintptr(spec.MemoryLimitBytes)
	}
	r1, _, callErr := helperProcSetInfoJobObject.Call(
		uintptr(job),
		uintptr(windows.JobObjectExtendedLimitInformation),
		uintptr(unsafe.Pointer(&limits)),
		unsafe.Sizeof(limits),
	)
	if r1 == 0 {
		_ = windows.CloseHandle(job)
		return 0, callErr
	}
	ui := windows.JOBOBJECT_BASIC_UI_RESTRICTIONS{UIRestrictionsClass: helperJobUILimits}
	r1, _, callErr = helperProcSetInfoJobObject.Call(
		uintptr(job),
		uintptr(windows.JobObjectBasicUIRestrictions),
		uintptr(unsafe.Pointer(&ui)),
		unsafe.Sizeof(ui),
	)
	if r1 == 0 {
		_ = windows.CloseHandle(job)
		return 0, callErr
	}
	return job, nil
}

func createHelperRestrictedToken() (windows.Token, error) {
	var primary windows.Token
	if err := windows.OpenProcessToken(
		windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT,
		&primary,
	); err != nil {
		return 0, err
	}
	defer primary.Close()

	var restricted windows.Token
	r1, _, callErr := helperProcCreateRestrictedTok.Call(
		uintptr(primary),
		uintptr(helperDisableMaxPrivilege),
		0, 0,
		0, 0,
		0, 0,
		uintptr(unsafe.Pointer(&restricted)),
	)
	if r1 == 0 {
		return 0, callErr
	}
	lowSID, err := windows.StringToSid(helperLowIntegritySID)
	if err != nil {
		_ = restricted.Close()
		return 0, err
	}
	tml := windows.Tokenmandatorylabel{
		Label: windows.SIDAndAttributes{
			Sid:        lowSID,
			Attributes: windows.SE_GROUP_INTEGRITY,
		},
	}
	if err := windows.SetTokenInformation(
		restricted,
		windows.TokenIntegrityLevel,
		(*byte)(unsafe.Pointer(&tml)),
		uint32(unsafe.Sizeof(tml))+uint32(lowSID.Len()),
	); err != nil {
		_ = restricted.Close()
		return 0, err
	}
	return restricted, nil
}

func buildUTF16EnvBlock(env []string) ([]uint16, error) {
	var out []uint16
	for _, kv := range env {
		if strings.IndexByte(kv, 0) >= 0 {
			return nil, fmt.Errorf("%w: helper env entry %q contains a NUL byte", ErrInvalidConfig, kv)
		}
		if kv == "" {
			continue
		}
		out = append(out, utf16.Encode([]rune(kv))...)
		out = append(out, 0)
	}
	if len(out) == 0 {
		out = append(out, 0)
	}
	out = append(out, 0)
	return out, nil
}

// Name returns the diagnostic name of the helper process.
func (h *HelperProcess) Name() string {
	if h == nil {
		return ""
	}
	return h.name
}

// PID returns the OS process identifier of the helper.
func (h *HelperProcess) PID() int {
	if h == nil {
		return 0
	}
	return h.pid
}

// Done returns a channel closed once the helper process exits.
func (h *HelperProcess) Done() <-chan struct{} {
	if h == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return h.doneCh
}

// Wait blocks until the helper exits and returns its exit error, if any. A
// non-zero exit code gives a *HelperExitError.
func (h *HelperProcess) Wait() error {
	if h == nil {
		return nil
	}
	<-h.doneCh
	return h.waitErr
}

// Kill ends the Job Object of the helper. That ends the helper and every
// process that it started, also after the helper itself exited. Kill does
// nothing after Close released the job. It is idempotent.
func (h *HelperProcess) Kill() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.killed.Store(true)
	if h.job != 0 {
		if err := windows.TerminateJobObject(h.job, HelperKillExitCode); err == nil {
			return nil
		}
	}
	if h.proc != 0 {
		select {
		case <-h.doneCh:
			return nil
		default:
		}
		return windows.TerminateProcess(h.proc, HelperKillExitCode)
	}
	return nil
}

// Close terminates the helper if still running, waits until exit, and closes
// its Windows Job Object and process handles.
func (h *HelperProcess) Close() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		<-h.doneCh
		return nil
	}
	h.closed = true
	h.mu.Unlock()

	killErr := h.Kill()
	<-h.doneCh

	h.mu.Lock()
	job := h.job
	proc := h.proc
	h.job = 0
	h.proc = 0
	h.mu.Unlock()

	if job != 0 {
		_ = windows.CloseHandle(job)
	}
	if proc != 0 {
		_ = windows.CloseHandle(proc)
	}
	return killErr
}
