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

package procdeps

import (
	stdcontext "context"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/seccheck"
	pb "z.gfire.dev/gvx/pkg/sentry/seccheck/points/points_go_proto"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// trackers maps the kernel of a sandbox to its tracker. The system call
// tables belong to the process, so each call finds its sandbox here.
var (
	trackers sync.Map // *kernel.Kernel -> *Tracker
	// attached is the number of entries of trackers. A sandbox without a
	// tracker pays one atomic load for each system call.
	attached atomic.Int32
	// observe adds the path observer and the exit observer of the process
	// at the first Attach call.
	observe sync.Once
)

// wrap returns the handler of the system call name with the rules of the
// tracker around fn.
func wrap(name string, fn kernel.SyscallFn) kernel.SyscallFn {
	s, ok := specs[name]
	if !ok {
		s = spec{class: pin, fd: -1, fd2: -1}
	}
	return func(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		if attached.Load() == 0 {
			return fn(t, sysno, args)
		}
		tr, ok := trackers.Load(t.Kernel())
		if !ok {
			return fn(t, sysno, args)
		}
		return tr.(*Tracker).run(&s, fn, t, sysno, args)
	}
}

// wrapped is the code address that every handler of wrap shares.
var wrapped = reflect.ValueOf(wrap("", nil)).Pointer()

// Install puts the rules of the tracker around every handler of every
// system call table of the process. Call it from an init function, after
// every other change of the tables: a handler that replaces a wrapped one
// later has no rule, and Attach refuses to work with such a table.
func Install() {
	for _, table := range kernel.SyscallTables() {
		for sysno, sc := range table.Table {
			if sc.Fn == nil || reflect.ValueOf(sc.Fn).Pointer() == wrapped {
				continue
			}
			sc.Fn = wrap(sc.Name, sc.Fn)
			table.Table[sysno] = sc
		}
		table.Init()
	}
}

// installed returns an error when a handler of a system call table lacks
// the rules of the tracker.
func installed() error {
	for _, table := range kernel.SyscallTables() {
		for sysno, sc := range table.Table {
			if sc.Fn != nil && reflect.ValueOf(sc.Fn).Pointer() != wrapped {
				return fmt.Errorf("procdeps: system call %d (%s) of %s/%s has no rule: Install did not run after the last change of the table", sysno, sc.Name, table.OS, table.Arch)
			}
		}
	}
	return nil
}

// Attach makes tr follow the processes of k. Call it before the first task
// of k runs: a process that began without the tracker depends on every
// promise.
func (tr *Tracker) Attach(k *kernel.Kernel) error {
	if err := installed(); err != nil {
		return err
	}
	observe.Do(func() {
		vfs.SetPathObserver(observer{})
		seccheck.Global.AppendSink(exitSink{}, []seccheck.PointReq{{Pt: seccheck.PointTaskExit}})
	})
	if _, loaded := trackers.LoadOrStore(k, tr); loaded {
		return fmt.Errorf("procdeps: the kernel already has a tracker")
	}
	attached.Add(1)
	return nil
}

// Detach ends the work of the tracker of k.
func Detach(k *kernel.Kernel) {
	if _, loaded := trackers.LoadAndDelete(k); loaded {
		attached.Add(-1)
	}
}

// observer gives the path resolutions of a call to its tracker.
type observer struct{}

// callOf returns the call that the path resolution of ctx belongs to. A
// system call resolves its paths with its task as the context.
func callOf(ctx stdcontext.Context) *call {
	if attached.Load() == 0 {
		return nil
	}
	t, ok := ctx.(*kernel.Task)
	if !ok {
		return nil
	}
	tr, ok := trackers.Load(t.Kernel())
	if !ok {
		return nil
	}
	s, ok := tr.(*Tracker).slots.Load(t)
	if !ok {
		return nil
	}
	return s.cur.Load()
}

// PathSwitched implements vfs.PathObserver.
func (observer) PathSwitched(ctx stdcontext.Context, from, to *vfs.Filesystem) {
	if cl := callOf(ctx); cl != nil {
		cl.tr.pathSwitched(cl, from, to)
	}
}

// PathResolved implements vfs.PathObserver.
func (observer) PathResolved(ctx stdcontext.Context, fs *vfs.Filesystem) {
	if cl := callOf(ctx); cl != nil {
		cl.tr.pathResolved(cl, fs)
	}
}

// exitSink gives the end of each task to its tracker.
type exitSink struct {
	seccheck.SinkDefaults
}

// Name implements seccheck.Sink.
func (exitSink) Name() string { return "gvx-procdeps" }

// Status implements seccheck.Sink.
func (exitSink) Status() seccheck.SinkStatus { return seccheck.SinkStatus{} }

// Stop implements seccheck.Sink.
func (exitSink) Stop() {}

// TaskExit implements seccheck.Sink.
func (exitSink) TaskExit(ctx context.Context, _ seccheck.FieldSet, _ *pb.TaskExit) error {
	if attached.Load() == 0 {
		return nil
	}
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return nil
	}
	if tr, ok := trackers.Load(t.Kernel()); ok {
		tr.(*Tracker).exited(t)
	}
	return nil
}
