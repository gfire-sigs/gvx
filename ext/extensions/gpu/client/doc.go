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

// Package gpurender starts the GPU renderer process (gvx-gpu-renderer) of one
// sandbox and runs the protocol of package gpuproto with it.
//
// Start must run before the host lockdown. On darwin it creates a socketpair
// and starts a process. The renderer inherits its end of the socketpair as
// descriptor 3, confines itself, and answers HELLO. Blob replies carry a POSIX
// shared-memory descriptor in an SCM_RIGHTS message.
//
// On Windows, Start creates three anonymous pipes: one for requests, one for
// replies, and one for stderr. It starts the renderer through
// Options.SpawnHelper, which confines the renderer in a Job Object with a
// restricted token. The renderer finds its pipe ends in the handle list of
// package helperhandles, at the positions gpuproto.PipeRequests and
// gpuproto.PipeReplies. No message carries a descriptor, so CreateResource and
// CreateBlob return ErrNoBacking.
//
// The Client then serves concurrent calls on both hosts. A call writes one
// request frame, and one reader goroutine matches each reply to its request by
// sequence number.
//
// The renderer is untrusted. A protocol violation, end of file, process exit,
// or reply timeout loses the renderer. On loss, the Client kills the process,
// fails every pending and later call with gpuproto.ErrRendererLost, and
// reports the loss once to EventSink. The Client never starts a second process.
// On Windows, the kill ends the Job Object, so it also ends every process that
// the renderer started.
//
// Start works on darwin and on Windows. On every other OS, Start returns
// ErrUnsupported.
package gpurender
