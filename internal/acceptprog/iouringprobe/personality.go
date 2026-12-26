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

//go:build linux

package main

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

func testIdentityPersonality() error { return runProbeChild("identity-personality-child") }

func runIdentityPersonalityChild() error {
	return withOpRig(ioUringParams{}, checkPersonalities)()
}

// checkPersonalities submits requests with the credentials of root after the
// process gives up all of its privileges.
func checkPersonalities(g *opRig) error {
	fd, err := unix.Open("/proc/sys/kernel/dmesg_restrict", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	g.fds = append(g.fds, fd)
	root, errno := g.register(ioRingRegisterPersonality, nil, 0)
	if errno != 0 {
		return fmt.Errorf("REGISTER_PERSONALITY as root: %w", errno)
	}
	if err := dropToNobody(); err != nil {
		return err
	}
	nobody, errno := g.register(ioRingRegisterPersonality, nil, 0)
	if errno != 0 || nobody == root {
		return fmt.Errorf("REGISTER_PERSONALITY as nobody = %d (%w), root has %d", nobody, errno, root)
	}

	// Only CAP_SYS_ADMIN may write the sysctl.
	write := func(personality int, flags uint8, value string) ioUringSQE {
		return ioUringSQE{
			Opcode: ioRingOpWrite, Flags: flags, FD: int32(fd), Addr: g.text(value), Len: uint32(len(value)),
			Personality: uint16(personality),
		}
	}
	nop := func(personality int) ioUringSQE {
		return ioUringSQE{Opcode: ioRingOpNOP, Personality: uint16(personality)}
	}
	eperm, einval := -int32(unix.EPERM), -int32(unix.EINVAL)
	const unknown = 4242
	if err := g.steps([]opStep{
		{"personality 0", write(0, 0, "1\n"), eperm},
		{"root", write(root, 0, "1\n"), 2},
		{"root on a worker", write(root, ioSQEAsync, "0\n"), 2},
		{"nobody", write(nobody, 0, "1\n"), eperm},
		{"unknown personality", nop(unknown), einval},
	}); err != nil {
		return err
	}
	if err := g.checkPipeOwner(root); err != nil {
		return err
	}

	other, err := newOpRig(ioUringParams{})
	if err != nil {
		return err
	}
	defer other.close()
	if err := other.step("personality of another ring", nop(root), einval); err != nil {
		return err
	}
	if _, errno := g.register(ioRingUnregisterPersonality, nil, uint32(root)); errno != 0 {
		return fmt.Errorf("UNREGISTER_PERSONALITY: %w", errno)
	}
	return g.step("unregistered personality", nop(root), einval)
}

// checkPipeOwner creates a pipe as root and compares its owner.
func (g *opRig) checkPipeOwner(root int) error {
	fds, addr := g.int32Pair()
	sqe := pipeOp(addr, unix.O_CLOEXEC, 0)
	sqe.Personality = uint16(root)
	if err := g.step("PIPE as root", sqe, 0); err != nil {
		return err
	}
	g.fds = append(g.fds, int(fds[0]), int(fds[1]))
	var st unix.Stat_t
	if err := unix.Fstat(int(fds[0]), &st); err != nil {
		return err
	}
	if st.Uid != 0 || st.Gid != 0 {
		return errors.New("PIPE as root: the owner of the pipe is not root")
	}
	return nil
}
