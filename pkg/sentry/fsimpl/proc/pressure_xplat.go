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

package proc

import (
	"bytes"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

const (
	// pressureMaxWriteLen is the longest trigger that a pressure file accepts.
	pressureMaxWriteLen = 32
	// pressureMinWindowUS is the shortest window of a trigger, in microseconds.
	pressureMinWindowUS = 500000
	// pressureMaxWindowUS is the longest window of a trigger, in microseconds.
	pressureMaxWindowUS = 10000000
)

// pressureResource describes one file of /proc/pressure.
type pressureResource struct {
	name string
	// hasFull reports whether the file has a full line. The file cpu has none.
	hasFull bool
}

// pressureResources lists the files of /proc/pressure.
var pressureResources = []pressureResource{
	{name: "cpu"},
	{name: "io", hasFull: true},
	{name: "memory", hasFull: true},
}

// pressureData implements vfs.DynamicBytesSource for one pressure file. The
// sentry never records a stall, so every value is zero.
type pressureData struct {
	hasFull bool
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (d pressureData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	buf.WriteString("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
	if d.hasFull {
		buf.WriteString("full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
	}
	return nil
}

// pressureFile is one file of /proc/pressure. A read shows the pressure. A
// write sets a trigger on the description.
type pressureFile struct {
	kernfs.DynamicBytesFile
	hasFull bool
}

// Open implements kernfs.Inode.Open. It overrides DynamicBytesFile.Open, so
// the description supports triggers and epoll.
func (f *pressureFile) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	data, err := f.Data(ctx)
	if err != nil {
		return nil, err
	}
	fd := &pressureFD{hasFull: f.hasFull}
	if err := fd.InitWithImpl(fd, rp.Mount(), d, data, f.Locks(), opts.Flags, rp.Credentials()); err != nil {
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// pressureFD is an open file of /proc/pressure. It holds one trigger. The
// trigger never fires, because the sentry never records a stall.
//
// The implementation passes fd as the vfs.FileDescriptionImpl, so the
// overrides below take effect.
type pressureFD struct {
	kernfs.DynamicBytesFD

	hasFull bool
	// trigger is set by the first valid write. Later writes fail with EBUSY.
	trigger atomicbitops.Bool
	// queue holds the waiters of the description. No event is ever sent.
	queue waiter.Queue
}

// Write implements vfs.FileDescriptionImpl.Write. The text of src is a
// trigger. The first valid trigger sets the trigger of the description.
func (fd *pressureFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	creds := auth.CredentialsFromContext(ctx)
	if creds == nil || !creds.HasRootCapability(linux.CAP_SYS_RESOURCE) {
		return 0, linuxerr.EPERM
	}
	n := src.NumBytes()
	if n > pressureMaxWriteLen {
		return 0, linuxerr.EINVAL
	}
	text := make([]byte, n)
	if _, err := src.CopyIn(ctx, text); err != nil {
		return 0, err
	}
	if err := checkPressureTrigger(text, fd.hasFull); err != nil {
		return 0, err
	}
	if !fd.trigger.CompareAndSwap(false, true) {
		return 0, linuxerr.EBUSY
	}
	return n, nil
}

// Readiness implements waiter.Waitable.Readiness. Reads and writes are always
// ready. The priority and error events are ready only before a trigger.
func (fd *pressureFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	ready := waiter.ReadableEvents | waiter.WritableEvents
	if !fd.trigger.Load() {
		ready |= waiter.EventPri | waiter.EventErr
	}
	return ready & mask
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *pressureFD) Epollable() bool {
	return true
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *pressureFD) EventRegister(e *waiter.Entry) error {
	fd.queue.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *pressureFD) EventUnregister(e *waiter.Entry) {
	fd.queue.EventUnregister(e)
}

// checkPressureTrigger returns nil when text is a valid trigger. The form is
// "some STALL WINDOW" or, when hasFull is true, "full STALL WINDOW". STALL and
// WINDOW are decimal microseconds. One trailing newline or zero byte is
// allowed. Any other invalid text returns EINVAL.
func checkPressureTrigger(text []byte, hasFull bool) error {
	if n := len(text); n > 0 && (text[n-1] == '\n' || text[n-1] == 0) {
		text = text[:n-1]
	}
	fields := strings.Split(string(text), " ")
	if len(fields) != 3 {
		return linuxerr.EINVAL
	}
	switch fields[0] {
	case "some":
	case "full":
		if !hasFull {
			return linuxerr.EINVAL
		}
	default:
		return linuxerr.EINVAL
	}
	stall, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return linuxerr.EINVAL
	}
	window, err := strconv.ParseUint(fields[2], 10, 64)
	if err != nil {
		return linuxerr.EINVAL
	}
	if window < pressureMinWindowUS || window > pressureMaxWindowUS {
		return linuxerr.EINVAL
	}
	if stall < 1 || stall > window {
		return linuxerr.EINVAL
	}
	return nil
}

// addPressureDir adds the directory /proc/pressure to contents. Only a kernel
// that runs an Android guest gets the directory.
func (fs *filesystem) addPressureDir(ctx context.Context, root *auth.Credentials, k *kernel.Kernel, contents map[string]kernfs.Inode) {
	if !k.AndroidGuest() {
		return
	}
	children := make(map[string]kernfs.Inode, len(pressureResources))
	for _, r := range pressureResources {
		f := &pressureFile{hasFull: r.hasFull}
		f.DynamicBytesFile.Init(ctx, root, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), pressureData{hasFull: r.hasFull}, 0o666)
		children[r.name] = f
	}
	contents["pressure"] = fs.newStaticDir(ctx, root, children)
}
