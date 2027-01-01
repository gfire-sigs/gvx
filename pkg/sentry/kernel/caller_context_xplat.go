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

// Identity of the caller of a context that has no task, such as an io_uring
// worker. Code that restricts a caller reads the identity here. It must not
// take a missing task for a caller without restrictions.

package kernel

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
)

// callerContextID is the type of the Context.Value keys in this file.
type callerContextID int

// CtxThreadGroup is a Context.Value key for the *ThreadGroup on whose behalf a
// context without a task runs. Linux runs the worker threads of io_uring in
// the thread group of the submitter.
const CtxThreadGroup callerContextID = iota

// CallerThreadGroup returns the thread group of the caller of ctx, or nil if
// ctx names none, as the supervisor context does.
func CallerThreadGroup(ctx context.Context) *ThreadGroup {
	if t := TaskFromContext(ctx); t != nil {
		return t.tg
	}
	tg, _ := ctx.Value(CtxThreadGroup).(*ThreadGroup)
	return tg
}

// SendSignalFromCaller sends info to t on behalf of the caller of ctx; see
// SendSignalFrom. The signal comes from the sentry itself, and is forced, only
// if ctx names no thread group. A caller whose tasks all exited keeps its PID
// namespace.
func (t *Task) SendSignalFromCaller(ctx context.Context, info *linux.SignalInfo) error {
	return t.sendSignal(info, false /* group */, t.tg.signalForcedFromGroup(CallerThreadGroup(ctx)))
}

// CallerCgroupNamespace returns the cgroup namespace of the caller of ctx, or
// nil if ctx names none. The supervisor context names the root cgroup
// namespace. A reference is taken on the returned namespace.
func CallerCgroupNamespace(ctx context.Context) *CgroupNamespace {
	if cgns := GetCgroupNamespaceFromContext(ctx); cgns != nil {
		return cgns
	}
	if t := TaskFromContext(ctx); t != nil {
		return t.GetCgroupNamespace()
	}
	return nil
}
