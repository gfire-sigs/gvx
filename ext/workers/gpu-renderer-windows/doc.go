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

// Command gpu-renderer-windows is the GPU renderer of a Windows sandbox. It serves the GPU1 protocol
// with the copy feature. It draws with the virgl decoder of ggfx on a Direct3D 11 device.
//
// The worker opens the device on the hardware adapter. When that fails, it writes one log line with the
// reason and opens the device on WARP, the software adapter of Windows. The log line "adapter <name>"
// names the adapter of the device. The token warp in the variable GGFX_DIRECTX selects WARP without a
// try of the hardware adapter. The client of the sandbox gives the worker a scrubbed environment without
// that variable, so only tests and manual runs use it.
//
// The sandbox starts the worker before the host lockdown. The worker gets two pipe handles. It reads
// requests from the first and writes replies and events to the second. The worker never maps guest
// memory. Each transfer carries its rows over the pipes.
//
// The client can also ask for the attach feature, and the worker grants it. A resource then lives until
// RES_UNREF, whatever the contexts do. The root decoder of the family holds each resource. RES_ATTACH
// and RES_DETACH change which guest contexts can use it. The end of a context only detaches it.
//
// One goroutine serves the whole decoder family. The goroutine stays on its OS thread, because the
// Direct3D 11 device needs one thread. That goroutine reads each frame, runs it, and writes the reply.
//
// The input of the client is untrusted. A frame that breaks the protocol ends the worker. A command
// that the decoder refuses ends only its guest context. The worker then sends CTX_LOST and keeps
// serving the other contexts. A panic of the decoder leaves the family in an unknown state. So it ends
// the worker with the exit code of a protocol fault, after CTX_LOST for the context of the request.
//
// After one device opened, the worker opens no other device. After each request, it asks the decoder
// whether the GPU removed or reset the device, for example after a timeout detection and recovery of
// Windows. A lost device does not recover. So the worker writes a log line with the reason of the loss,
// reads no more requests, and writes no more replies or events. It closes the decoders and ends with the
// exit code gpuproto.ExitDeviceLost.
//
// A command that fails because of the removal first loses its context with CTX_LOST, and the log names
// that context. The query after that request then ends the worker. A panic while the decoders close
// after a loss still gives the exit code of a protocol fault. In each case the client reports one loss
// of the renderer. So one sandbox causes at most one reset of the host GPU.
//
// # Compiler process
//
// The device compiles each HLSL stage in a compiler process, not in the worker. The compiler process is
// the worker program with the single argument compilerArg. It reads framed requests on its standard
// input and writes framed replies on its standard output. Each length field has a limit, and the reader
// verifies the limit before it allocates the frame. The process starts at the first compile.
//
// The worker creates the process suspended, with a copy of its own token at the untrusted integrity
// level and protected process/thread DACLs with explicit OWNER RIGHTS (D:P(A;;GA;;;SY)(A;;0x101000;;;OW)
// for the process, D:P(A;;GA;;;SY)(A;;0x100000;;;OW) for the thread). This revokes implicit WRITE_DAC
// and prevents sibling sandboxes of the same user from opening the process with write, VM, or terminate
// rights while still allowing SYNCHRONIZE and limited query. The handle list of the start holds only the
// two pipes, so the process inherits no other handle of the worker. The worker ends of the pipes are not
// inheritable. The worker assigns the process to a new job and then resumes it.
//
// The job ends the process at the close of its last handle and after an unhandled exception. The job
// holds one process and limits its committed memory to 1 GiB. The job of the process nests under the
// helper job of the sandbox. Windows refuses UI limits on such a job, so the process gets the UI limits
// of the helper job through the nesting. When the job of the worker lacks one of them, the worker sets
// them on the new job. When an outer job then refuses the assign, the worker writes a log line and uses
// a job without UI limits.
//
// One compile has a time limit of 5 s, with a cumulative 15 s compile budget per SUBMIT so slow shader
// batches stay below the client submit timeout (30 s). After a timeout, the worker ends the job, writes
// a log line, and fails without retrying. An unexpected process exit during a compile retries once in a
// new process while the SUBMIT budget remains. The device records compile errors, timeouts within full
// per-compile budget, and repeated crashes, and does not compile that text of a pipeline again. Its
// record holds at most 256 texts and keeps the first 4 KiB of each error text. Budget-clamped or
// expired SUBMIT timeouts wrap virgl.ErrCompilerUnavailable so innocent shaders are not cached as bad.
// The device records no failure of its built-in draws.
//
// A process that does not start, or a request that does not go out, is a failure of the compiler, not
// of the text. Its error wraps virgl.ErrCompilerUnavailable, so the device does not record it. The log
// lines of the start, of each timeout, and of each end during a compile go through the log limiter of
// the worker. The working folder of the process is the working folder of the worker.
//
// # Build and test
//
// This module is outside the workspace of ext/go.work, and the go command refuses it inside that
// workspace. It uses local replace lines for the root module, the ext module, and ggfx. Run every go
// command in this directory with GOWORK=off:
//
//	GOWORK=off GGFX_DIRECTX=warp go test ./... -count=1
//
// The replay tests draw on WARP, so their pixels and capsets do not depend on the GPU of the host. The
// in-memory tests open WARP directly, and each worker child of a test gets GGFX_DIRECTX=warp.
//
// Every file of the module is for Windows. A build for another OS finds no package.
package main
