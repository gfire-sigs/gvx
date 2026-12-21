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

//go:build amd64

package arch

import (
	"io"

	"z.gfire.dev/gvx/pkg/cpuid"
)

// PtraceSetRegs implements Context.PtraceSetRegs. It replaces
// State.PtraceSetRegs, which keeps a made-up TLS segment selector when the
// segment base is 0.
//
// ptraceGetRegs reports _FS_TLS_SEL or _GS_TLS_SEL when the real selector is 0
// and the base is a 32-bit value. A tracer that writes the registers back must
// not give the task that selector, because the whpx platform rejects it. This
// method thus ignores the made-up selector when the real selector is 0. A
// made-up selector that a tracer writes over a real selector stays.
func (c *Context64) PtraceSetRegs(src io.Reader) (int, error) {
	fs, gs := c.Regs.Fs, c.Regs.Gs
	n, err := c.State.PtraceSetRegs(src)
	if err != nil {
		return n, err
	}
	if fs == 0 && c.Regs.Fs == _FS_TLS_SEL {
		c.Regs.Fs = 0
	}
	if gs == 0 && c.Regs.Gs == _GS_TLS_SEL {
		c.Regs.Gs = 0
	}
	return n, nil
}

// PtraceSetRegSet implements Context.PtraceSetRegSet. It sends a write of the
// general registers to Context64.PtraceSetRegs, because
// State.PtraceSetRegSet calls State.PtraceSetRegs.
func (c *Context64) PtraceSetRegSet(regset uintptr, src io.Reader, maxlen int, fs cpuid.FeatureSet) (int, error) {
	if regset == _NT_PRSTATUS && maxlen >= ptraceRegistersSize {
		return c.PtraceSetRegs(src)
	}
	return c.State.PtraceSetRegSet(regset, src, maxlen, fs)
}
