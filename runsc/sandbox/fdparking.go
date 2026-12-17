//go:build linux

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

package sandbox

import (
	"fmt"
	"os"
	"runtime"
	"strconv"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/internal/xsys/unix"

	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/platform/platformdesc"
	"z.gfire.dev/gvx/runsc/boot/sentryapi"
	"z.gfire.dev/gvx/runsc/cmd/sandboxsetup"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/gvisorbinaries"
	"z.gfire.dev/gvx/runsc/specutils"
)

// Overridden in tests.
var cpuIdleStateCapEnabled = sandboxsetup.CPUIdleStateCapEnabled

// parkedFDs are files for the FD parking sidecar to inherit and hold.
// Note: Remember to use `runtime.KeepAlive` on this in functions where it may
// fall out of scope early but you need the files to remain open.
type parkedFDs []*os.File

// close closes the files in this process.
func (p parkedFDs) close() {
	for _, f := range p {
		_ = f.Close()
	}
}

// slowLinkFiles returns the files of `args` that are slow to release.
func slowLinkFiles(args *sentryapi.CreateLinksAndRoutesArgs) parkedFDs {
	var files parkedFDs
	idx := 0
	for i := range args.FDBasedLinks {
		link := &args.FDBasedLinks[i]
		for ch := 0; ch < link.NumChannels && idx < len(args.Files); ch++ {
			if !link.IsProxy {
				files = append(files, args.Files[idx])
			}
			idx++
		}
	}
	return files
}

// startFDParking starts the FD parking sidecar of the sandbox in the
// background. See `//runsc/fdparking`.
//
// Returns the Sentry's end of the socket to the sidecar, or `nil` if the
// Sentry has no slow-to-release FDs.
// Also returns a function that waits for the sidecar to have started.
// If the socket can't be created, returns `nil`.
func (s *Sandbox) startFDParking(conf *config.Config, spec *specs.Spec, files parkedFDs) (*os.File, func()) {
	// One predicate for each FD that the Sentry sends.
	// LINT.IfChange
	var predicates []string
	if p, err := platformdesc.Lookup(conf.Platform); err == nil && p.Requirements.ParkedFDPredicate != "" {
		// A restore makes a second platform.
		predicates = append(predicates, p.Requirements.ParkedFDPredicate, p.Requirements.ParkedFDPredicate)
	}
	if cpuIdleStateCapEnabled(spec, conf) {
		predicates = append(predicates, sandboxsetup.CPUDMALatencyPath)
	}
	// LINT.ThenChange(../fdparking/fdparking.c)
	if len(files) == 0 && len(predicates) == 0 {
		return nil, func() {}
	}
	var sentrySocket, sidecarSocket *os.File
	if len(predicates) > 0 {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			log.Warningf("PERF: FD parking: cannot create socket: %v. This slows down gVisor sandbox teardown, and ends the host CPU idle state cap if there is one.", err)
			return nil, func() {}
		}
		sentrySocket = os.NewFile(uintptr(fds[0]), "FD parking socket (Sentry end)")
		sidecarSocket = os.NewFile(uintptr(fds[1]), "FD parking socket (sidecar end)")
	}
	started := make(chan struct{})
	go func() {
		defer close(started)
		if err := s.spawnFDParking(sidecarSocket, predicates, files); err != nil {
			log.Warningf("PERF: FD parking: cannot start sidecar %q: %v. This slows down gVisor sandbox teardown, and ends the host CPU idle state cap if there is one.", gvisorbinaries.FDParking.Name, err)
		}
		if sidecarSocket != nil {
			// Don't wait for this. If the sidecar has closed its end, this
			// close releases the files of the messages that the sidecar
			// didn't read, and this could block.
			go sidecarSocket.Close()
		}
	}()
	return sentrySocket, func() { <-started }
}

// spawnFDParking starts the FD parking sidecar.
// `socket` is its end of the socket from the Sentry, or nil.
// `predicates` describe the FDs that it takes from the Sentry.
func (s *Sandbox) spawnFDParking(socket *os.File, predicates []string, files parkedFDs) error {
	pidfd, err := specutils.OpenProcess(s.Pid.Load(), s.PidIdentity)
	if err != nil {
		return fmt.Errorf("cannot open sandbox process: %w", err)
	}
	defer unix.Close(pidfd)
	devNull, err := unix.Open(os.DevNull, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("cannot open %s: %w", os.DevNull, err)
	}
	defer unix.Close(devNull)
	// LINT.IfChange
	fds := make([]uintptr, 5, 5+len(files))
	fds[0] = uintptr(devNull)
	fds[1] = uintptr(devNull)
	fds[2] = uintptr(devNull)
	fds[3] = uintptr(pidfd)
	if socket == nil {
		fds[4] = uintptr(devNull)
	} else {
		fds[4] = socket.Fd()
	}
	for _, f := range files {
		fds = append(fds, f.Fd())
	}
	pid, err := gvisorbinaries.FDParking.ForkExec(gvisorbinaries.Options{
		Argv:  append([]string{gvisorbinaries.FDParking.Name, strconv.Itoa(len(files))}, predicates...),
		Files: fds,
		// The sidecar must outlive this process and not die with its session.
		SysProcAttr: &unix.SysProcAttr{Setsid: true},
	})
	// LINT.ThenChange(../fdparking/fdparking.c)
	runtime.KeepAlive(files)
	if err != nil {
		return fmt.Errorf("cannot fork/exec: %w", err)
	}
	log.Infof("FD parking sidecar started, PID: %d, holding %d files, predicates: %q", pid, len(files), predicates)
	go func() {
		// Reap it if it exits before this process does.
		var status unix.WaitStatus
		for {
			_, err := unix.Wait4(pid, &status, 0, nil)
			if err == unix.EINTR {
				continue
			}
			if err == nil && status.Exited() && status.ExitStatus() != 0 {
				log.Warningf("PERF: FD parking: sidecar (PID %d) exited with status %d. This slows down gVisor sandbox teardown, and ends the host CPU idle state cap if there is one.", pid, status.ExitStatus())
			}
			return
		}
	}()
	return nil
}
