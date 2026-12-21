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
