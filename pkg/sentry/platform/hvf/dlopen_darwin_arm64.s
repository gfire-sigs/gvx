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

TEXT ·dlopenTrampoline(SB),NOSPLIT,$0-0
	JMP	libc_dlopen(SB)

TEXT ·addrOfDlopen(SB),NOSPLIT,$0-8
	MOVD	$·dlopenTrampoline(SB), R0
	MOVD	R0, ret+0(FP)
	RET

TEXT ·dlsymTrampoline(SB),NOSPLIT,$0-0
	JMP	libc_dlsym(SB)

TEXT ·addrOfDlsym(SB),NOSPLIT,$0-8
	MOVD	$·dlsymTrampoline(SB), R0
	MOVD	R0, ret+0(FP)
	RET

TEXT ·machAbsoluteTimeTrampoline(SB),NOSPLIT,$0-0
	JMP	libc_mach_absolute_time(SB)

TEXT ·addrOfMachAbsoluteTime(SB),NOSPLIT,$0-8
	MOVD	$·machAbsoluteTimeTrampoline(SB), R0
	MOVD	R0, ret+0(FP)
	RET
