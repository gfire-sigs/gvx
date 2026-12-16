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

package linux

import (
	goContext "context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// taskWorkInterruptBound bounds each wait in the test below.
const taskWorkInterruptBound = 2 * time.Second

// TestIOUringSQPollTaskWorkIgnoresSyntheticInterrupt verifies that task work
// drained inside io_uring_enter does not observe the interrupt that queued it.
// The SQPOLL goroutine queues a task-bound SPLICE from /proc/self/mounts and
// interrupts the owner while it runs in the Sentry. Before the fix, the owner
// then drained the request in io_uring_enter with the interrupt still pending,
// so VFS.GenerateProcMounts saw ctx.Interrupted() and the CQE carried EINTR.
// Linux clears TIF_NOTIFY_SIGNAL before io_run_task_work runs the work.
func TestIOUringSQPollTaskWorkIgnoresSyntheticInterrupt(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sqpoll-taskwork-interrupt")
	h.run(t, func(task *kernel.Task) error {
		if err := setupOffTaskFilesystems(h, task); err != nil {
			return err
		}
		mounts, err := mxOpen(task, "/proc/self/mounts", linux.O_RDONLY, 0)
		if err != nil {
			return fmt.Errorf("open /proc/self/mounts: %w", err)
		}
		_, wfd, err := makeFileOpsPipeFDs(task, h.scratch+512, 0)
		if err != nil {
			return err
		}
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		sqe := liburingPrepSplice(mounts, -1, wfd, -1, 64, 0)
		sqe.userData = 10
		raw := sqe.marshal()
		if _, err := task.CopyOutBytes(sqesAddr, raw[:]); err != nil {
			return err
		}
		if err := sqPollPushTail(task, ringsAddr, params, 1); err != nil {
			return err
		}
		// Wait in the Sentry until the SQPOLL goroutine queues the task
		// work and interrupts this task. The poller can sleep with
		// IORING_SQ_NEED_WAKEUP before it reads the new tail, so wake it
		// then. Do not wait for CQEs before the interrupt arrives, because
		// GETEVENTS would run the task work first.
		for deadline := time.Now().Add(taskWorkInterruptBound); !task.Interrupted(); {
			if time.Now().After(deadline) {
				return fmt.Errorf("SQPOLL did not queue task work within %v", taskWorkInterruptBound)
			}
			flags, err := getUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Flags))
			if err != nil {
				return err
			}
			if flags&linux.IORING_SQ_NEED_WAKEUP != 0 {
				if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
					{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
				}); err != nil {
					return fmt.Errorf("io_uring_enter(SQ_WAKEUP): %w", err)
				}
			}
			time.Sleep(time.Millisecond)
		}
		if _, err := ioUringEnterBounded(task, ringFD, 0, 1, 0, taskWorkInterruptBound); err != nil {
			return fmt.Errorf("SPLICE from /proc/self/mounts with SQPOLL: no CQE within %v: %w", taskWorkInterruptBound, err)
		}
		cqe, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 10 || cqe.Res <= 0 {
			return fmt.Errorf("SPLICE from /proc/self/mounts with SQPOLL = %+v, want user_data 10 and res > 0", cqe)
		}
		return nil
	})
}

// hookedRPCClient runs onRead once, inside the first Read call.
type hookedRPCClient struct {
	offTaskRPCClient
	once   sync.Once
	onRead func()
}

func (c *hookedRPCClient) Read(ctx goContext.Context, rel string, offset, length int64) ([]byte, error) {
	c.once.Do(c.onRead)
	return c.offTaskRPCClient.Read(ctx, rel, offset, length)
}

// TestIOUringTaskWorkEnqueueDoesNotInterruptDrain verifies that a request
// queued by another goroutine while the owner runs task work does not
// interrupt the request that the owner runs. The owner runs a task-bound
// SPLICE from an rpcfs file, which blocks in ctx.Block until the client
// returns. Inside the client call, a pipe write from a non-task goroutine
// wakes an armed READ and queues it to the same owner. Before the fix,
// that enqueue interrupted the owner, ctx.Block returned early, and the
// SPLICE completed with EINTR.
func TestIOUringTaskWorkEnqueueDoesNotInterruptDrain(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-taskwork-enqueue-drain")
	h.run(t, func(task *kernel.Task) error {
		if err := mxMkdirAll(task, "/mx"); err != nil {
			return err
		}
		dir, err := offTaskHostDir(h, "rpcfs-hook")
		if err != nil {
			return err
		}
		if err := os.WriteFile(dir+"/f", []byte("rpcfs data\n"), 0o666); err != nil {
			return err
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			return err
		}
		h.onRelease(root.Close)
		rfd, wfd, err := makeFileOpsPipeFDs(task, h.scratch+512, 0)
		if err != nil {
			return err
		}
		_, outFD, err := makeFileOpsPipeFDs(task, h.scratch+520, 0)
		if err != nil {
			return err
		}
		w := task.GetFile(wfd)
		if w == nil {
			return linuxerr.EBADF
		}
		defer w.DecRef(task)
		sctx := task.Kernel().SupervisorContext()
		client := &hookedRPCClient{offTaskRPCClient: offTaskRPCClient{root: root}}
		client.onRead = func() {
			// The pipe write wakes the armed READ and queues it to the
			// owner from this goroutine. Keep the RPC open long enough for
			// an interrupt to reach ctx.Block.
			if _, err := w.Write(sctx, writeBytesIOSeq("abc"), vfs.WriteOptions{}); err != nil {
				t.Errorf("pipe write in rpcfs hook: %v", err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err := mountRPCFS(task, client, "/mx/rpcfs"); err != nil {
			return err
		}
		src, err := mxOpen(task, "/mx/rpcfs/f", linux.O_RDONLY, 0)
		if err != nil {
			return err
		}
		ring, err := newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		read := liburingPrepRead(rfd, h.scratch+1024, 8, ^uint64(0))
		read.userData = 1
		if err := ring.submitOnly(read); err != nil {
			return err
		}
		splice := liburingPrepSplice(src, -1, outFD, -1, 64, 0)
		splice.flags |= linux.IOSQE_ASYNC
		splice.userData = 2
		if err := ring.submitOnly(splice); err != nil {
			return err
		}
		got := map[uint64]int32{}
		for len(got) < 2 {
			cqe, err := waitOneBounded(ring, taskWorkInterruptBound)
			if err != nil {
				return fmt.Errorf("after %v: %w", got, err)
			}
			got[cqe.UserData] = cqe.Res
		}
		if got[1] != 3 {
			return fmt.Errorf("armed READ res = %d, want 3", got[1])
		}
		if got[2] != int32(len("rpcfs data\n")) {
			return fmt.Errorf("SPLICE from rpcfs res = %d, want %d", got[2], len("rpcfs data\n"))
		}
		return nil
	})
}
