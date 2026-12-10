// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package hostfs

import (
	goContext "context"
	"errors"
	"sync"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/usermem"
)

// ChangeGate holds the changes that the guest makes to the host directory. A
// host process can see such a change at once, so the change is an output of
// the sandbox. A sandbox whose volume defers its host flush sets a gate, and a
// change then reaches the host directory only when the volume changes that it
// can depend on are on stable storage.
//
// A read has no gate of its own. A read of a range with dirty pages of a
// mapping writes those pages first, and that write waits as every write of
// mapped pages does. The host can also set the access time of a host file
// that the guest reads. The gate does not hold that.
type ChangeGate interface {
	// Idle reports that a change can reach the host now. hostfs calls it on
	// every change, so it must be cheap.
	Idle() bool
	// Wait blocks until the changes that the guest made before the call can
	// reach the host. It returns an error when they can never reach it, or
	// when ctx ends first.
	Wait(ctx goContext.Context) error
}

// beforeChange waits at the gate before a call of the guest changes the host
// directory. The caller holds no lock of hostfs. A signal ends the wait, and
// the call then changed nothing.
//
// The wait covers the arguments that the system call copied before it
// entered hostfs. The data of a write and the pages of a mapping reach
// hostfs later, so they have their own waits (gatedWrite, FlushLocked).
func (w *Workspace) beforeChange(ctx context.Context) error {
	g := w.gate
	if g == nil || g.Idle() {
		return nil
	}
	waitCtx, cancel := goContext.WithCancel(goContext.Background())
	defer cancel()
	done := make(chan struct{})
	var waitErr error
	go func() {
		defer close(done)
		waitErr = g.Wait(waitCtx)
	}()
	if err := ctx.Block(done); err != nil {
		cancel()
		<-done
		if errors.Is(err, linuxerr.ErrInterrupted) {
			return linuxerr.ERESTARTSYS
		}
		return linuxerr.EINTR
	}
	if waitErr != nil {
		return linuxerr.EIO
	}
	return nil
}

// beforeLateChange waits at the gate before a change that no call of the
// guest makes directly: the pages of a mapping that reach the host file, and
// the removal of the hidden host file of a file without a name when its
// inode ends. The caller holds locks of hostfs and has no task, so a signal
// does not end the wait. The wait ends when a host flush of each volume
// covers the promises of the call. That takes at most the rest of the flush
// that runs and one more flush.
//
// The wait is under locks that a page fault of another thread needs, and the
// removal of a hidden file waits under the lock of the file system. The wait
// must therefore not depend on a guest thread. The volume guarantees that:
// between a promise and its durable event, the flusher waits only for the
// host flush, and it takes no lock that a guest thread holds across a wait
// (startDurabilityFlusher of ext4lite). A host flush that does not return
// keeps the wait, as it keeps a sync call of a volume without the option.
func (w *Workspace) beforeLateChange() error {
	g := w.gate
	if g == nil || g.Idle() {
		return nil
	}
	if err := g.Wait(goContext.Background()); err != nil {
		return linuxerr.EIO
	}
	return nil
}

// gatedWritePiece is the largest part of a write that hostfs copies before
// one wait at the gate.
const gatedWritePiece = 256 << 10

var gatedWriteBuffers = sync.Pool{New: func() any {
	b := make([]byte, gatedWritePiece)
	return &b
}}

// gatedWrite writes src through write, in pieces, behind the gate of the
// workspace. It copies a piece from the memory of the guest, waits at the
// gate, and then writes the copy. A second thread of the guest can change the
// memory during the wait, and the copy keeps that change away from the host
// file. write gets a source that hostfs owns.
//
// A write that is larger than one piece is not atomic against another write
// to the same file.
func (w *Workspace) gatedWrite(ctx context.Context, src usermem.IOSequence, write func(piece usermem.IOSequence) (int64, error)) (int64, error) {
	if src.NumBytes() == 0 {
		return write(src)
	}
	bp := gatedWriteBuffers.Get().(*[]byte)
	defer gatedWriteBuffers.Put(bp)
	var total int64
	for src.NumBytes() > 0 {
		buf := (*bp)[:min(int64(len(*bp)), src.NumBytes())]
		copied, copyErr := src.CopyIn(ctx, buf)
		if copied == 0 {
			return total, copyErr
		}
		if err := w.beforeChange(ctx); err != nil {
			return total, err
		}
		n, err := write(usermem.BytesIOSequence(buf[:copied]))
		total += n
		if err != nil || n < int64(copied) {
			return total, err
		}
		if copyErr != nil {
			return total, copyErr
		}
		src = src.DropFirst(copied)
	}
	return total, nil
}
