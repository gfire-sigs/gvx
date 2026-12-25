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

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/ironpark/ggfx/virgl"
	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/pkg/gvx/helperhandles"
)

const (
	// compilerJobLimits are the limits of the job of a compiler process. The close of the last handle of
	// the job ends the process. An unhandled exception ends the process without a dialog. The job holds
	// one process, and it limits the committed memory of the process.
	compilerJobLimits = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION |
		windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS | windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY
	// compilerActiveProcesses is the active process limit of the job of a compiler process.
	compilerActiveProcesses = 1
	// compilerUILimits are the UI limits of the helper job of the sandbox, which the compiler process
	// also gets.
	compilerUILimits = windows.JOB_OBJECT_UILIMIT_HANDLES | windows.JOB_OBJECT_UILIMIT_READCLIPBOARD |
		windows.JOB_OBJECT_UILIMIT_WRITECLIPBOARD
	// compilerIntegritySID is the integrity level of the token of a compiler process: untrusted. The
	// label of each process at a higher level refuses the compiler process the rights to read or change
	// that process.
	compilerIntegritySID = "S-1-16-0"
	// compilerRestrictedProcessSDDL and compilerRestrictedThreadSDDL revoke
	// implicit OWNER RIGHTS (WRITE_DAC/READ_CONTROL) and restrict non-SYSTEM
	// same-user OpenProcess/OpenThread access to SYNCHRONIZE (+ limited query
	// for process). The parent worker still receives full-access handles from
	// CreateProcessAsUser.
	compilerRestrictedProcessSDDL = "D:P(A;;GA;;;SY)(A;;0x101000;;;OW)"
	compilerRestrictedThreadSDDL  = "D:P(A;;GA;;;SY)(A;;0x100000;;;OW)"
	// compilerKillExitCode is the exit code that the worker gives to a compiler process that it ends.
	compilerKillExitCode = 0x4b494c4c
	// compilerEndWait is the longest time that the worker waits for the end of a compiler process that
	// it ended. It is also the longest wait for the read of the reply after that end.
	compilerEndWait = 2 * time.Second
)

// compilerConfig holds the settings of one compiler client.
type compilerConfig struct {
	// path is the program of the compiler process, and args are its arguments. In production the
	// worker starts itself with compilerArg.
	path string
	args []string
	// env is the environment of the compiler process. Nil gives the environment of the worker. The start
	// removes the handle list of the worker from it.
	env []string
	// dir is the working folder of the compiler process. A GPU driver can write a log folder there.
	dir string
	// timeLimit is the longest time of one compile, and memoryLimit is the largest committed memory of
	// the process, in bytes.
	timeLimit   time.Duration
	memoryLimit uint64
	// log writes one line of a kind through the limiter of the worker.
	log func(kind, format string, args ...any)
}

// compiler is the client of the compiler process of one worker. The process starts at the first
// compile, and again at the next compile after each end of it. Its job ends it after a time limit and
// keeps it below a memory limit.
//
// Only the goroutine of the device calls compile. close may run on another goroutine.
type compiler struct {
	cfg compilerConfig

	mu             sync.Mutex
	proc           *compilerProcess // the running process, or nil
	closed         bool
	starts         int       // the processes that started
	requests       int       // the requests that went out
	submitDeadline time.Time // zero when outside a SUBMIT budget
}

// beginSubmit sets a cumulative compile deadline for the active SUBMIT call.
func (c *compiler) beginSubmit(budget time.Duration) {
	c.mu.Lock()
	if budget > 0 {
		c.submitDeadline = time.Now().Add(budget)
	} else {
		c.submitDeadline = time.Time{}
	}
	c.mu.Unlock()
}

// endSubmit clears the active SUBMIT compile deadline.
func (c *compiler) endSubmit() {
	c.mu.Lock()
	c.submitDeadline = time.Time{}
	c.mu.Unlock()
}

// compileBudget returns the remaining time budget for one compile try,
// whether that budget was clamped below c.cfg.timeLimit by the active SUBMIT
// deadline, and whether the SUBMIT budget has already expired.
func (c *compiler) compileBudget() (budget time.Duration, clamped, expired bool) {
	budget = c.cfg.timeLimit
	c.mu.Lock()
	dl := c.submitDeadline
	c.mu.Unlock()
	if dl.IsZero() {
		return budget, false, false
	}
	rem := time.Until(dl)
	if rem <= 0 {
		return 0, true, true
	}
	if rem < budget {
		return rem, true, false
	}
	return budget, false, false
}

// newCompiler returns a compiler client with cfg. It starts no process.
func newCompiler(cfg compilerConfig) *compiler {
	if cfg.log == nil {
		cfg.log = func(string, string, ...any) {}
	}
	return &compiler{cfg: cfg}
}

// compile compiles the HLSL text src of one stage in the compiler process. It is the option Compile of
// the device.
//
// A compile error, a timeout, and a bad reply are recorded as failures of the text without retrying so
// a slow shader cannot stall past the client submit timeout. An unexpected process exit during compile
// retries once in a new process while the active SUBMIT compile budget has time left.
//
// A failure to start the process, or a failure to send the whole request, wraps
// virgl.ErrCompilerUnavailable. The device does not record it. After each failure except a compile
// error, the client ends the job of the process, and the next compile starts a new process.
func (c *compiler) compile(src, entry, target string) ([]byte, error) {
	req, err := appendCompileRequest(nil, compileRequest{src: src, entry: entry, target: target})
	if err != nil {
		return nil, fmt.Errorf("compiler: %w", err)
	}
	code, again, err := c.try(req, target)
	if again {
		code, _, err = c.try(req, target)
	}
	return code, err
}

// try sends the request req to the compiler process and waits at most the effective time limit for the
// reply. It starts a process when none runs. again is true only after an unexpected process exit during
// compile.
func (c *compiler) try(req []byte, target string) (code []byte, again bool, err error) {
	budget, clamped, expired := c.compileBudget()
	if expired {
		c.cfg.log("compiler timeout", "SUBMIT compile budget expired before compiling a %s text", target)
		return nil, false, fmt.Errorf("compiler: %w: the SUBMIT compile budget expired before compiling %s", virgl.ErrCompilerUnavailable, target)
	}
	p, err := c.running()
	if err != nil {
		return nil, false, fmt.Errorf("compiler: start the compiler process: %w: %w", virgl.ErrCompilerUnavailable, err)
	}
	c.mu.Lock()
	c.requests++
	c.mu.Unlock()

	deadline := time.Now().Add(budget)
	done := make(chan exchange, 1)
	go func() { done <- p.exchange(req) }()
	timer := time.NewTimer(budget)
	defer timer.Stop()
	var x exchange
	select {
	case x = <-done:
	case <-timer.C:
		c.end(p, 0)
		waitExchange(done)
		c.cfg.log("compiler timeout", "compiler process %d did not compile a %s text in %v, so the worker ended it", p.pid, target, budget)
		if clamped {
			return nil, false, fmt.Errorf("compiler: %w: the SUBMIT compile budget expired after %v while compiling %s in compiler process %d", virgl.ErrCompilerUnavailable, budget, target, p.pid)
		}
		return nil, false, fmt.Errorf("compiler: the compile took more than %v, so the worker ended compiler process %d", budget, p.pid)
	}
	switch {
	case x.writeErr != nil:
		exit := c.end(p, 0)
		return nil, false, fmt.Errorf("compiler: send the request to compiler process %d (exit code %#x): %w: %w", p.pid, exit, virgl.ErrCompilerUnavailable, x.writeErr)
	case errors.Is(x.readErr, io.ErrUnexpectedEOF):
		// The process closed its reply pipe. It gets the rest of the time limit to exit with its own code.
		exit := c.end(p, time.Until(deadline))
		c.cfg.log("compiler end", "compiler process %d ended during a %s compile with exit code %#x", p.pid, target, exit)
		return nil, true, fmt.Errorf("compiler: compiler process %d ended during the compile with exit code %#x", p.pid, exit)
	case x.readErr != nil:
		exit := c.end(p, 0)
		c.cfg.log("compiler end", "compiler process %d sent a bad reply to a %s compile, so the worker ended it (exit code %#x): %v", p.pid, target, exit, x.readErr)
		return nil, false, fmt.Errorf("compiler: compiler process %d sent a bad reply: %w", p.pid, x.readErr)
	case x.reply.failed:
		return nil, false, errors.New(x.reply.message)
	}
	return x.reply.code, false, nil
}

// running returns the running process. It starts a new process when no process runs, or when the last
// process ended between two compiles.
func (c *compiler) running() (*compilerProcess, error) {
	c.mu.Lock()
	p, closed := c.proc, c.closed
	c.mu.Unlock()
	if closed {
		return nil, errors.New("the compiler client is closed")
	}
	if p != nil && p.exited() {
		code := c.end(p, 0)
		c.cfg.log("compiler end", "compiler process %d ended between two compiles with exit code %#x", p.pid, code)
		p = nil
	}
	if p != nil {
		return p, nil
	}
	p, err := startCompilerProcess(c.cfg)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		p.end(0)
		return nil, errors.New("the compiler client is closed")
	}
	c.proc = p
	c.starts++
	c.cfg.log("compiler start", "compiler process %d started", p.pid)
	return p, nil
}

// end ends the process p and forgets it. It returns the exit code of p.
func (c *compiler) end(p *compilerProcess, grace time.Duration) uint32 {
	c.mu.Lock()
	if c.proc == p {
		c.proc = nil
	}
	c.mu.Unlock()
	return p.end(grace)
}

// close ends the running process. A compile after close fails with virgl.ErrCompilerUnavailable.
func (c *compiler) close() {
	c.mu.Lock()
	p := c.proc
	c.proc, c.closed = nil, true
	c.mu.Unlock()
	if p != nil {
		p.end(0)
	}
}

// waitExchange waits for the read of a reply after the worker ended the job of its process. The end of
// the process closes the pipes, so the read returns. The wait has a bound, because a read that does not
// return must not hold the worker.
func waitExchange(done <-chan exchange) {
	select {
	case <-done:
	case <-time.After(compilerEndWait):
	}
}

// compilerProcess is one compiler process with its job and the worker ends of its two pipes.
type compilerProcess struct {
	pid      uint32
	requests *os.File      // the write end of the request pipe
	replies  *bufio.Reader // the read end of the reply pipe
	pipe     *os.File      // the file of replies

	mu       sync.Mutex
	process  windows.Handle // zero after end
	job      windows.Handle
	exitCode uint32
}

// exchange is the result of one request.
type exchange struct {
	reply    compileReply
	writeErr error // the whole request did not go out
	readErr  error // the whole reply did not come back
}

// exchange writes the request req and reads the reply. It runs on a goroutine of its own, so the worker
// can end the process when the time limit passes.
func (p *compilerProcess) exchange(req []byte) exchange {
	if _, err := p.requests.Write(req); err != nil {
		return exchange{writeErr: err}
	}
	reply, err := readCompileReply(p.replies)
	if err != nil {
		return exchange{readErr: err}
	}
	return exchange{reply: reply}
}

// exited reports whether the process ended.
func (p *compilerProcess) exited() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.process == 0 {
		return true
	}
	event, err := windows.WaitForSingleObject(p.process, 0)
	return err == nil && event == windows.WAIT_OBJECT_0
}

// end closes every handle of p and returns the exit code of the process. It first waits at most grace
// for the exit of the process. When the process still runs, end ends its job and waits at most
// compilerEndWait for the process. A second call returns the same code.
func (p *compilerProcess) end(grace time.Duration) uint32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.process == 0 {
		return p.exitCode
	}
	wait := uint32(0)
	if grace > 0 {
		wait = uint32(grace.Milliseconds())
	}
	if event, err := windows.WaitForSingleObject(p.process, wait); err != nil || event != windows.WAIT_OBJECT_0 {
		// TerminateJobObject ends each process of the job.
		if err := windows.TerminateJobObject(p.job, compilerKillExitCode); err != nil {
			_ = windows.TerminateProcess(p.process, compilerKillExitCode)
		}
		_, _ = windows.WaitForSingleObject(p.process, uint32(compilerEndWait.Milliseconds()))
	}
	if err := windows.GetExitCodeProcess(p.process, &p.exitCode); err != nil {
		p.exitCode = compilerKillExitCode
	}
	_ = p.requests.Close()
	_ = p.pipe.Close()
	_ = windows.CloseHandle(p.process)
	_ = windows.CloseHandle(p.job)
	p.process, p.job = 0, 0
	return p.exitCode
}

// startCompilerProcess starts a compiler process with cfg. It creates the process suspended, with a
// handle list that holds only the child ends of the two pipes. It assigns the process to a new job with
// the limits of cfg, and then resumes it. So the process runs no instruction outside its job.
//
// No test covers the suspended start. Without it, the process runs the first instructions of its
// runtime before the assign. A test cannot see those instructions without a race.
func startCompilerProcess(cfg compilerConfig) (_ *compilerProcess, ferr error) {
	if cfg.path == "" {
		return nil, errors.New("the compiler config has no program")
	}
	uiLimits := workerJobUILimits()&compilerUILimits != compilerUILimits
	job, err := newCompilerJob(cfg.memoryLimit, uiLimits)
	if err != nil {
		return nil, fmt.Errorf("create the job: %w", err)
	}
	defer func() {
		if ferr != nil && job != 0 {
			_ = windows.CloseHandle(job)
		}
	}()
	reqR, reqW, err := newPipe()
	if err != nil {
		return nil, fmt.Errorf("create the request pipe: %w", err)
	}
	// After the start only the child holds its ends of the pipes. So the end of the child closes them.
	defer reqR.Close()
	defer func() {
		if ferr != nil {
			_ = reqW.Close()
		}
	}()
	repR, repW, err := newPipe()
	if err != nil {
		return nil, fmt.Errorf("create the reply pipe: %w", err)
	}
	defer repW.Close()
	defer func() {
		if ferr != nil {
			_ = repR.Close()
		}
	}()

	pi, err := createSuspended(cfg, reqR, repW)
	if err != nil {
		return nil, fmt.Errorf("create the process %s: %w", cfg.path, err)
	}
	err = windows.AssignProcessToJobObject(job, pi.Process)
	if uiLimits && errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
		// An outer job with UI limits refuses UI limits on a job inside it. Its own UI limits apply.
		_ = windows.CloseHandle(job)
		if job, err = newCompilerJob(cfg.memoryLimit, false); err == nil {
			err = windows.AssignProcessToJobObject(job, pi.Process)
		}
		cfg.log("compiler job", "an outer job refused UI limits on the job of compiler process %d, so that job has none; the UI limits of the outer job apply", pi.ProcessId)
	}
	if err != nil {
		_ = windows.TerminateProcess(pi.Process, compilerKillExitCode)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		return nil, fmt.Errorf("assign the process to its job: %w", err)
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateJobObject(job, compilerKillExitCode)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		return nil, fmt.Errorf("resume the process: %w", err)
	}
	_ = windows.CloseHandle(pi.Thread)
	return &compilerProcess{
		pid:      pi.ProcessId,
		requests: reqW,
		replies:  bufio.NewReaderSize(pipeReader{repR}, readBufferBytes),
		pipe:     repR,
		process:  pi.Process,
		job:      job,
	}, nil
}

func buildCompilerSecurityAttrs() (procSD, threadSD *windows.SECURITY_DESCRIPTOR, procSA, threadSA *windows.SecurityAttributes, err error) {
	procSD, err = windows.SecurityDescriptorFromString(compilerRestrictedProcessSDDL)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("build compiler process security descriptor: %w", err)
	}
	threadSD, err = windows.SecurityDescriptorFromString(compilerRestrictedThreadSDDL)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("build compiler thread security descriptor: %w", err)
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

func applyCompilerObjectDACL(handle windows.Handle, sd *windows.SECURITY_DESCRIPTOR) error {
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

func applyCompilerProcessAndThreadDACL(pi windows.ProcessInformation, procSD, threadSD *windows.SECURITY_DESCRIPTOR) error {
	if err := applyCompilerObjectDACL(pi.Process, procSD); err != nil {
		return fmt.Errorf("set compiler process DACL: %w", err)
	}
	if err := applyCompilerObjectDACL(pi.Thread, threadSD); err != nil {
		return fmt.Errorf("set compiler thread DACL: %w", err)
	}
	return nil
}

// createSuspended creates the suspended compiler process with an untrusted token. Its standard input is
// stdin, its standard output is stdout, and it has no standard error. The handle list of the start holds
// only inheritable copies of stdin and stdout. So the process inherits no other handle of the worker.
// The copies close before createSuspended returns.
func createSuspended(cfg compilerConfig, stdin, stdout *os.File) (windows.ProcessInformation, error) {
	var pi windows.ProcessInformation
	app, err := windows.UTF16PtrFromString(cfg.path)
	if err != nil {
		return pi, err
	}
	cmdLine, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{cfg.path}, cfg.args...)))
	if err != nil {
		return pi, err
	}
	var dir *uint16
	if cfg.dir != "" {
		if dir, err = windows.UTF16PtrFromString(cfg.dir); err != nil {
			return pi, err
		}
	}
	vars := cfg.env
	if vars == nil {
		vars = os.Environ()
	}
	block, err := envBlock(compilerEnv(vars))
	if err != nil {
		return pi, err
	}
	token, err := untrustedToken()
	if err != nil {
		return pi, fmt.Errorf("make the untrusted token: %w", err)
	}
	defer token.Close()

	// syscall.ForkLock makes each start of the syscall package in this process wait while the
	// inheritable copies exist. A start that does not take the lock can still inherit them.
	syscall.ForkLock.Lock()
	defer syscall.ForkLock.Unlock()
	in, err := inheritableCopy(stdin)
	if err != nil {
		return pi, fmt.Errorf("copy the request pipe: %w", err)
	}
	defer windows.CloseHandle(in)
	out, err := inheritableCopy(stdout)
	if err != nil {
		return pi, fmt.Errorf("copy the reply pipe: %w", err)
	}
	defer windows.CloseHandle(out)

	inherit := []windows.Handle{in, out}
	list, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return pi, fmt.Errorf("create the attribute list: %w", err)
	}
	defer list.Delete()
	if err := list.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&inherit[0]), uintptr(len(inherit))*unsafe.Sizeof(inherit[0])); err != nil {
		return pi, fmt.Errorf("set the handle list: %w", err)
	}
	si := windows.StartupInfoEx{ProcThreadAttributeList: list.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput, si.StdOutput = in, out
	procSD, threadSD, procSA, threadSA, err := buildCompilerSecurityAttrs()
	if err != nil {
		return pi, err
	}
	flags := uint32(windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW | windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT)
	err = windows.CreateProcessAsUser(token, app, cmdLine, procSA, threadSA, true, flags, &block[0], dir, &si.StartupInfo, &pi)
	runtime.KeepAlive(procSD)
	runtime.KeepAlive(threadSD)
	if err != nil {
		return pi, err
	}
	if err := applyCompilerProcessAndThreadDACL(pi, procSD, threadSD); err != nil {
		_ = windows.TerminateProcess(pi.Process, compilerKillExitCode)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		return windows.ProcessInformation{}, err
	}
	return pi, nil
}

// untrustedToken returns a primary token for a compiler process. It is a copy of the token of the
// worker at the untrusted integrity level. The caller closes it.
func untrustedToken() (_ windows.Token, ferr error) {
	var self windows.Token
	access := uint32(windows.TOKEN_DUPLICATE | windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_QUERY | windows.TOKEN_ADJUST_DEFAULT)
	if err := windows.OpenProcessToken(windows.CurrentProcess(), access, &self); err != nil {
		return 0, fmt.Errorf("open the token of the worker: %w", err)
	}
	defer self.Close()
	var token windows.Token
	if err := windows.DuplicateTokenEx(self, 0, nil, windows.SecurityImpersonation, windows.TokenPrimary, &token); err != nil {
		return 0, fmt.Errorf("copy the token of the worker: %w", err)
	}
	defer func() {
		if ferr != nil {
			_ = token.Close()
		}
	}()
	sid, err := windows.StringToSid(compilerIntegritySID)
	if err != nil {
		return 0, err
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: sid, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(token, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size()); err != nil {
		return 0, fmt.Errorf("set the integrity level %s: %w", compilerIntegritySID, err)
	}
	return token, nil
}

// newPipe returns the two ends of a new pipe. Neither end is inheritable, so only an explicit copy
// reaches a child.
func newPipe() (r, w *os.File, err error) {
	var rh, wh windows.Handle
	if err := windows.CreatePipe(&rh, &wh, nil, 0); err != nil {
		return nil, nil, err
	}
	return os.NewFile(uintptr(rh), "compiler-pipe-r"), os.NewFile(uintptr(wh), "compiler-pipe-w"), nil
}

// inheritableCopy returns an inheritable copy of the handle of f. The caller closes it.
func inheritableCopy(f *os.File) (windows.Handle, error) {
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

// envBlock returns the environment env as a block of UTF-16 strings for CreateProcess.
func envBlock(env []string) ([]uint16, error) {
	var block []uint16
	for _, kv := range env {
		if strings.IndexByte(kv, 0) >= 0 {
			return nil, fmt.Errorf("the environment entry %q holds a NUL byte", kv)
		}
		if kv == "" {
			continue
		}
		block = append(block, utf16.Encode([]rune(kv))...)
		block = append(block, 0)
	}
	if len(block) == 0 {
		block = append(block, 0)
	}
	return append(block, 0), nil
}

// compilerEnv returns the environment env of the worker without the handle list of the worker. The
// handle values of that list are not valid in the compiler process.
func compilerEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if name, _, _ := strings.Cut(kv, "="); strings.EqualFold(name, helperhandles.Env) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// newCompilerJob creates the job of a compiler process with compilerJobLimits, one active process, and
// the memory limit. With uiLimits, it also gives the job compilerUILimits.
//
// Windows refuses UI limits on a job that nests under a job with UI limits. The compiler process stays in
// the job of the worker, so the UI limits of that job apply to it. The start gives UI limits only when
// the job of the worker lacks one of them.
func newCompilerJob(memoryLimit uint64, uiLimits bool) (_ windows.Handle, ferr error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	defer func() {
		if ferr != nil {
			_ = windows.CloseHandle(job)
		}
	}()
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = compilerJobLimits
	limits.BasicLimitInformation.ActiveProcessLimit = compilerActiveProcesses
	limits.ProcessMemoryLimit = uintptr(memoryLimit)
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return 0, fmt.Errorf("set the limits: %w", err)
	}
	if !uiLimits {
		return job, nil
	}
	ui := windows.JOBOBJECT_BASIC_UI_RESTRICTIONS{UIRestrictionsClass: compilerUILimits}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectBasicUIRestrictions, uintptr(unsafe.Pointer(&ui)), uint32(unsafe.Sizeof(ui))); err != nil {
		return 0, fmt.Errorf("set the UI limits: %w", err)
	}
	return job, nil
}

// workerJobUILimits returns the UI limits of the job of the worker, or 0 when the worker is in no job.
func workerJobUILimits() uint32 {
	var ui windows.JOBOBJECT_BASIC_UI_RESTRICTIONS
	if err := windows.QueryInformationJobObject(0, windows.JobObjectBasicUIRestrictions, uintptr(unsafe.Pointer(&ui)), uint32(unsafe.Sizeof(ui)), nil); err != nil {
		return 0
	}
	return ui.UIRestrictionsClass
}
