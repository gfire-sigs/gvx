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
	"sync"
	"sync/atomic"
	"weak"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/outputgate"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/signalfd"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/timerfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/pipe"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// maxEpollDepth bounds the epoll instances that watch each other. A deeper
// chain takes every promise.
const maxEpollDepth = 4

// kind says which rule the calls on an open file follow.
type kind uint8

const (
	// kindWorld is an object without a rule: a terminal, a device, a file of
	// a file system that the tracker does not know. A call that reads it
	// takes every promise, and every other call is of class unknown.
	kindWorld kind = iota
	// kindState is a file that shows state of the kernel or of other
	// processes: proc, sysfs, cgroup. It follows the rule of kindWorld, but
	// a close call does nothing.
	kindState
	// kindNone is an object with no state that a process can change, apart
	// from a file lock: the null, zero, full, and random devices.
	kindNone
	// kindLabel is an object with labels: a file, a pipe, a socket.
	kindLabel
	// kindSink is a stdio stream of the sandbox. A write is an output of
	// the sandbox, and a read is an input from the host.
	kindSink
	// kindEpoll is an epoll instance.
	kindEpoll
	// kindPid is a pidfd. A process reads from it only that its process
	// ended, and it changes nothing with a call on the descriptor.
	kindPid
)

// object is the rule of one open file.
type object struct {
	kind kind
	// labels holds what a call on the file reads and changes.
	labels []*label
	// fs is the file system of a file whose label depends on the mounts of
	// the guest. See Tracker.fsLabel.
	fs *vfs.Filesystem
	// fifo is true for a pipe with a name.
	fifo bool
	// target is the process of a pidfd. It is nil for a process that was
	// gone when the tracker saw the descriptor for the first time.
	target *proc
	// dev is true for a device of kind kindWorld.
	dev bool

	// locked is true after a lock call on the open file. A lock of flock or
	// an open file description lock ends with the last reference to the open
	// file. mapped is true after an mmap call, and passed after a message of
	// a socket took the open file. Both hold a reference that ends without a
	// call that names the open file.
	locked, mapped, passed atomic.Bool

	// The fields below belong to an epoll instance. watch holds each object
	// that the instance watched at some time. An entry stays after an
	// EPOLL_CTL_DEL call, because the instance can watch one open file
	// through two descriptors. The entry of a closed file goes away when
	// the garbage collector frees the file.
	mu      sync.Mutex
	watch   map[weak.Pointer[object]]struct{}
	pruneAt int
}

// fsKind says how the files of one file system type get a label.
type fsKind uint8

const (
	// fsWorld is a file system without a rule.
	fsWorld fsKind = iota
	// fsState shows state of the kernel.
	fsState
	// fsOwn is a file system whose files nothing else shows: each mounted
	// instance has its own label.
	fsOwn
	// fsShared is a file system that can show the files of another one, or
	// files that the host also shows through another mount. All of them
	// share one label.
	fsShared
	// fsAnon holds objects without a name. A lookup there reads nothing.
	fsAnon
)

// fsKinds maps the name that a file system type gives itself to its rule.
// ext4lite names itself ext4. The file systems of the host and the overlay
// share one label, because two mounts can show the same file there.
var fsKinds = map[string]fsKind{
	"ext4":    fsOwn,
	"tmpfs":   fsOwn,
	"erofs":   fsShared,
	"overlay": fsShared,
	"hostfs":  fsShared,
	"rpcfs":   fsShared,
	"9p":      fsShared,
	"proc":    fsState,
	"sysfs":   fsState,
	"cgroup":  fsState,
	"cgroup2": fsState,
	// The device directory of the sandbox is a tmpfs with its own name.
	"dev":    fsOwn,
	"pipefs": fsAnon,
	"sockfs": fsAnon,
}

// fsLabel returns the label of the files of fs, or nil with the rule of a
// file system that has no label.
func (tr *Tracker) fsLabel(fs *vfs.Filesystem) (*label, fsKind) {
	k := fsKinds[fs.FilesystemType().Name()]
	switch k {
	case fsOwn:
		// A mount of the guest can show the files of a file system a second
		// time, as an overlay does. A mount call has no rule, so it ends the
		// process scope, and this label is safe.
		l, _ := tr.fsLabels.LoadOrStore(fs, func() *label { return newLabel(tr.gate) })
		return l, k
	case fsShared:
		return tr.files, k
	}
	return nil, k
}

// Sink is an open file that is a stream of the sandbox: a write of a process
// to it is an output that takes the ticket of Tracker.TicketFor, and a read
// is an input from the host. The implementation of a file description has
// this method to get the rule of such a stream.
type Sink interface {
	OutputSink()
}

// object returns the rule of file.
func (tr *Tracker) object(t *kernel.Task, file *vfs.FileDescription) *object {
	if o, ok := tr.objects.Load(file); ok {
		return o
	}
	o := tr.classify(t, file)
	o, _ = tr.objects.LoadOrStore(file, func() *object { return o })
	return o
}

func (tr *Tracker) classify(t *kernel.Task, file *vfs.FileDescription) *object {
	own := func() *object { return &object{kind: kindLabel, labels: []*label{newLabel(tr.gate)}} }
	if target, ok := kernel.PIDFDTarget(file); ok {
		o := &object{kind: kindPid}
		if target != nil {
			o.target = tr.procOf(target)
		}
		return o
	}
	switch impl := file.Impl().(type) {
	case Sink:
		return &object{kind: kindSink, labels: []*label{newLabel(tr.gate)}}
	case *pipe.VFSPipeFD:
		l, _ := tr.pipes.LoadOrStore(impl.Pipe(), func() *label { return newLabel(tr.gate) })
		_, k := tr.fsLabel(file.Mount().Filesystem())
		return &object{kind: kindLabel, labels: []*label{l}, fifo: k != fsAnon}
	case *eventfd.EventFileDescription, *timerfd.TimerFileDescription, *signalfd.SignalFileDescription:
		return own()
	case *vfs.EpollInstance:
		o := own()
		o.kind = kindEpoll
		return o
	case socket.Socket:
		// Two sockets of the guest can be the two ends of one connection,
		// and the tracker does not know which. Every socket shares a label.
		return &object{kind: kindLabel, labels: []*label{newLabel(tr.gate), tr.socks}}
	}

	fs := file.Mount().Filesystem()
	_, k := tr.fsLabel(fs)
	if k == fsState {
		return &object{kind: kindState}
	}
	stat, err := file.Stat(t, vfs.StatOptions{Mask: linux.STATX_TYPE})
	if err != nil {
		return &object{kind: kindWorld, dev: true}
	}
	switch stat.Mode & linux.S_IFMT {
	case linux.S_IFBLK:
		return &object{kind: kindWorld, dev: true}
	case linux.S_IFCHR:
		// The memory devices of Linux: null, zero, full, random, urandom.
		if stat.RdevMajor == 1 {
			switch stat.RdevMinor {
			case 3, 5, 7, 8, 9:
				return &object{kind: kindNone}
			}
		}
		return &object{kind: kindWorld, dev: true}
	case linux.S_IFREG, linux.S_IFDIR, linux.S_IFLNK:
		if k == fsOwn || k == fsShared {
			return &object{kind: kindLabel, fs: fs}
		}
	}
	// A file of another file system, and an object without a file type,
	// such as an inotify instance.
	return &object{kind: kindWorld}
}

// hold sets flag, one of the three marks of o. The open file of a message
// goes away with the socket, so its labels take what the sockets hold from
// here. A device in a message, and a lock that ends with the reference of a
// message, have no rule. Neither has a lock on an open file that a process
// mapped before: the tracker does not know that process. The mmap rule
// covers a mapping of an open file with a lock.
func (tr *Tracker) hold(o *object, flag *atomic.Bool) {
	if flag.Swap(true) {
		return
	}
	switch flag {
	case &o.passed:
		for _, l := range o.labels {
			l.feed(tr.socks)
		}
		if o.locked.Load() || o.dev {
			tr.pin()
		}
	case &o.locked:
		if o.mapped.Load() || o.passed.Load() {
			tr.pin()
		}
	case &o.mapped:
		if o.locked.Load() && o.kind != kindLabel {
			tr.pin()
		}
	}
}

// labelsOf returns the labels of o.
func (tr *Tracker) labelsOf(o *object) []*label {
	if o.fs != nil {
		l, _ := tr.fsLabel(o.fs)
		return []*label{l}
	}
	return o.labels
}

// watchObject makes the epoll instance ep watch target.
func (ep *object) watchObject(target *object) {
	wp := weak.Make(target)
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if ep.watch == nil {
		ep.watch = make(map[weak.Pointer[object]]struct{})
	}
	if _, ok := ep.watch[wp]; ok {
		return
	}
	if len(ep.watch) >= ep.pruneAt {
		for w := range ep.watch {
			if w.Value() == nil {
				delete(ep.watch, w)
			}
		}
		ep.pruneAt = 2*len(ep.watch) + 8
	}
	ep.watch[wp] = struct{}{}
}

// ready returns what a process takes when it reads an event of o: the
// promises of the object, and for an epoll instance those of every object
// that it watches. ok is false for an object without a label, whose reader
// takes every promise.
func (tr *Tracker) ready(o *object, depth int) (t outputgate.Ticket, ok bool) {
	switch o.kind {
	case kindWorld, kindState:
		return t, false
	case kindNone:
		return t, true
	case kindPid:
		return tr.pidTicket(o)
	}
	for _, l := range tr.labelsOf(o) {
		t = t.Join(l.ticket(tr.all))
	}
	if o.kind != kindEpoll {
		return t, true
	}
	if depth >= maxEpollDepth {
		return t, false
	}
	o.mu.Lock()
	watch := make([]*object, 0, len(o.watch))
	for w := range o.watch {
		if target := w.Value(); target != nil {
			watch = append(watch, target)
		}
	}
	o.mu.Unlock()
	for _, target := range watch {
		wt, ok := tr.ready(target, depth+1)
		if !ok {
			return t, false
		}
		t = t.Join(wt)
	}
	return t, true
}

// pidTicket returns what a process takes when it reads the state of the
// process of the pidfd o: the end of a process depends on everything that
// the process depended on. ok is false for a process that the tracker never
// saw.
func (tr *Tracker) pidTicket(o *object) (t outputgate.Ticket, ok bool) {
	if o.target == nil {
		return t, false
	}
	return o.target.cell().ticket(tr.all), true
}
