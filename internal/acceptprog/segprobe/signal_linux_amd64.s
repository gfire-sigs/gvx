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

//go:build linux && amd64

#include "textflag.h"

// segHandler is the SIGUSR1 handler of the signal child. It makes the system
// call getppid, which the tracer sees as a syscall stop inside the handler. It
// returns through segRestorer. The kernel calls it with the C calling
// convention.
TEXT ·segHandler(SB), NOSPLIT|NOFRAME, $0-0
	MOVQ $110, AX
	SYSCALL
	RET

// segRestorer calls rt_sigreturn, which is system call 15 on amd64.
TEXT ·segRestorer(SB), NOSPLIT|NOFRAME, $0-0
	MOVQ $15, AX
	SYSCALL

// func handlerPC() uintptr
TEXT ·handlerPC(SB), NOSPLIT, $0-8
	LEAQ ·segHandler(SB), AX
	MOVQ AX, ret+0(FP)
	RET

// func restorerPC() uintptr
TEXT ·restorerPC(SB), NOSPLIT, $0-8
	LEAQ ·segRestorer(SB), AX
	MOVQ AX, ret+0(FP)
	RET
