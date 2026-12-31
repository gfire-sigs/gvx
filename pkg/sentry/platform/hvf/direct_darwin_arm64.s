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

//go:build darwin && arm64

#include "textflag.h"

// func threadSlot(offset uintptr) uintptr
// The WORD is MRS X0, TPIDRRO_EL0. The low 3 bits do not belong to the address.
TEXT ·threadSlot(SB), NOSPLIT, $0-16
	MOVD	offset+0(FP), R1
	WORD	$0xd53bd060
	AND	$~7, R0
	MOVD	(R0)(R1), R0
	MOVD	R0, ret+8(FP)
	RET

// vcpuDestructor is the pthread key destructor. The exiting thread calls it with
// the C calling convention and R0 = *directRecord. It runs no Go code.
TEXT ·vcpuDestructor(SB), NOSPLIT|NOFRAME, $0-0
	SUB	$16, RSP
	STP	(R19, R30), (RSP)
	MOVD	R0, R19
	MOVD	0(R19), R0
	MOVD	8(R19), R1
	CALL	(R1)
	CBNZW	R0, kept // The vCPU still exists, so its slot stays in use.
	MOVD	$1, R1
	ADD	$16, R19, R0
	STLRW	R1, (R0)
kept:
	LDP	(RSP), (R19, R30)
	ADD	$16, RSP
	RET

TEXT ·addrOfVCPUDestructor(SB), NOSPLIT, $0-8
	MOVD	$·vcpuDestructor(SB), R0
	MOVD	R0, ret+0(FP)
	RET
