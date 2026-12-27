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

//go:build ignore

// Command init is process 1 of the initramfs that scripts/binderref/run.sh
// boots in QEMU on a real Linux kernel. It prints the kernel release, loads
// /binder_linux.ko with the parameter "devices=", runs /binderprobe, and
// powers off the machine.
//
// Each line of the probe output starts with "REF| " on the console. The
// script keeps only these lines, so kernel messages never enter the trace.
// Lines that start with "INIT| " or "ERR| " are diagnostics for a maintainer.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const (
	probePath    = "/binderprobe"
	modulePath   = "/binder_linux.ko"
	moduleParams = "devices="
	securityDir  = "/sys/kernel/security"
	lsmPath      = securityDir + "/lsm"

	// sysFinitModule is the x86-64 number of finit_module. The syscall package
	// of Go does not define it for linux/amd64. This program runs on amd64 only.
	sysFinitModule = 313

	// kmsgLines is the number of kernel records that a failed load prints.
	kmsgLines = 60
)

// Console prefixes. Only tracePrefix lines enter the reference trace.
const (
	tracePrefix = "REF| "
	infoPrefix  = "INIT| "
	errPrefix   = "ERR| "
)

// printMu keeps each console line in one write.
var printMu sync.Mutex

// emit writes one complete line to standard output, the trace channel.
func emit(prefix, text string) {
	emitTo(os.Stdout, prefix, text)
}

// emitTo writes one complete line to f.
func emitTo(f *os.File, prefix, text string) {
	printMu.Lock()
	defer printMu.Unlock()
	_, _ = f.WriteString(prefix + text + "\n")
}

// mount is one file system that init mounts before it runs the probe.
type mount struct {
	source, target, fstype string
}

// mounts lists the file systems that the probe needs. The probe creates the
// binder file system itself, under /dev/binderfs.
var mounts = []mount{
	{"proc", "/proc", "proc"},
	{"sysfs", "/sys", "sysfs"},
	{"devtmpfs", "/dev", "devtmpfs"},
}

func main() {
	// Only process 1 may power off the machine. Any other start exits at once.
	if os.Getpid() != 1 {
		emitTo(os.Stderr, errPrefix, "init must run as process 1")
		os.Exit(2)
	}
	defer powerOff()
	emit(tracePrefix, "REF-KERNEL "+kernelRelease())
	if err := mountFilesystems(); err != nil {
		emit(errPrefix, err.Error())
		return
	}
	reportLSM()
	if err := loadModule(); err != nil {
		emit(errPrefix, "load "+modulePath+": "+err.Error())
		dumpKmsg()
		return
	}
	emit(infoPrefix, "loaded "+modulePath)
	if err := runProbe(); err != nil {
		emit(errPrefix, "probe: "+err.Error())
	}
}

// kernelRelease returns the release string of the running kernel.
func kernelRelease() string {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return "unknown (" + err.Error() + ")"
	}
	return charsToString(uts.Release[:])
}

// mountFilesystems mounts every entry of mounts in order.
func mountFilesystems() error {
	for _, m := range mounts {
		if err := os.MkdirAll(m.target, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", m.target, err)
		}
		if err := syscall.Mount(m.source, m.target, m.fstype, 0, ""); err != nil {
			return fmt.Errorf("mount %s on %s: %w", m.fstype, m.target, err)
		}
	}
	return nil
}

// reportLSM mounts securityfs and prints the active security modules to
// standard error. A failure prints a line and the boot goes on.
func reportLSM() {
	if err := os.MkdirAll(securityDir, 0o755); err != nil {
		emitTo(os.Stderr, infoPrefix, "lsm: mkdir "+securityDir+": "+err.Error())
	}
	if err := syscall.Mount("securityfs", securityDir, "securityfs", 0, ""); err != nil {
		emitTo(os.Stderr, infoPrefix, "lsm: mount securityfs: "+err.Error())
	}
	b, err := os.ReadFile(lsmPath)
	if err != nil {
		emitTo(os.Stderr, infoPrefix, "lsm: read "+lsmPath+": "+err.Error())
		return
	}
	emitTo(os.Stderr, infoPrefix, "lsm: "+strings.TrimSpace(string(b)))
}

// loadModule loads modulePath with finit_module and the parameter string.
func loadModule() error {
	f, err := os.Open(modulePath)
	if err != nil {
		return err
	}
	defer f.Close()
	params := append([]byte(moduleParams), 0)
	if _, _, errno := syscall.Syscall(sysFinitModule, f.Fd(), uintptr(unsafe.Pointer(&params[0])), 0); errno != 0 {
		return errno
	}
	return nil
}

// dumpKmsg prints the last kernel records. It uses raw reads, because an
// os.File would wait for new records after the last one.
func dumpKmsg() {
	fd, err := syscall.Open("/dev/kmsg", syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		emit(errPrefix, "open /dev/kmsg: "+err.Error())
		return
	}
	defer syscall.Close(fd)
	var records []string
	buf := make([]byte, 8192)
	for {
		n, err := syscall.Read(fd, buf)
		if err == syscall.EPIPE {
			// The kernel overwrote this record. Read the next one.
			continue
		}
		if err != nil || n <= 0 {
			break
		}
		records = append(records, strings.TrimRight(string(buf[:n]), "\n"))
	}
	if len(records) > kmsgLines {
		records = records[len(records)-kmsgLines:]
	}
	for _, r := range records {
		emit(infoPrefix, "kmsg: "+r)
	}
}

// runProbe runs probePath and waits for it. Each stdout line gets
// tracePrefix, and each stderr line gets errPrefix.
func runProbe() error {
	cmd := exec.Command(probePath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go copyLines(&wg, stdout, tracePrefix)
	go copyLines(&wg, stderr, errPrefix)
	// Wait reads the pipes only after the copies end, as os/exec requires.
	wg.Wait()
	return cmd.Wait()
}

// copyLines prints each line of r with prefix, until r ends.
func copyLines(wg *sync.WaitGroup, r io.Reader, prefix string) {
	defer wg.Done()
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadString('\n')
		if line != "" {
			emit(prefix, strings.TrimSuffix(line, "\n"))
		}
		if err != nil {
			return
		}
	}
}

// powerOff flushes the disks and powers off the virtual machine.
func powerOff() {
	emit(infoPrefix, "power off")
	syscall.Sync()
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
}

// charsToString converts a C string of the utsname structure to a Go string.
func charsToString(cs []int8) string {
	b := make([]byte, 0, len(cs))
	for _, c := range cs {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}
