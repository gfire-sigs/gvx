// Copyright 2018 The containerd Authors.
// Copyright 2018 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

package runsc

import (
	"context"
	"fmt"
	"sync"

	cgroups "github.com/containerd/cgroups/v3/cgroup1"
	"github.com/containerd/containerd/v2/core/events"
	"github.com/containerd/containerd/v2/core/runtime"
	"github.com/containerd/log"
	"z.gfire.dev/gvx/internal/xsys/unix"
)

func newOOMEpoller(publisher events.Publisher) (*epoller, error) {
	fd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return nil, err
	}
	return &epoller{
		fd:        fd,
		publisher: publisher,
		set:       make(map[uint32]*item),
	}, nil
}

type epoller struct {
	mu sync.Mutex

	fd        int
	publisher events.Publisher

	// set maps the token of each registered eventfd to its item. The token,
	// not the eventfd, is the epoll event data: an fd number can be reused as
	// soon as remove closes it, while epoll_wait may already have returned an
	// event for it.
	//
	// +checklocks:mu
	set map[uint32]*item

	// nextToken is the token of the next registered eventfd.
	//
	// +checklocks:mu
	nextToken uint32
}

type item struct {
	id string
	cg cgroups.Cgroup
	// fd is the OOM eventfd of the container.
	fd uintptr
}

func (e *epoller) Close() error {
	return unix.Close(e.fd)
}

func (e *epoller) run(ctx context.Context) {
	var events [128]unix.EpollEvent
	for {
		select {
		case <-ctx.Done():
			e.Close()
			return
		default:
			n, err := unix.EpollWait(e.fd, events[:], -1)
			if err != nil {
				if err == unix.EINTR || err == unix.EAGAIN {
					continue
				}
				// The remaining errors (EBADF, EFAULT, EINVAL) are permanent, so
				// retrying would spin. Stop reporting OOM events rather than exit
				// the shim, which would take down every container it serves.
				log.L.WithError(err).Error("cgroups: epoll wait failed, no longer reporting OOM events")
				return
			}
			for i := 0; i < n; i++ {
				e.process(ctx, uint32(events[i].Fd))
			}
		}
	}
}

// add registers the OOM eventfd of the cgroup of the container with the given
// id.
//
// +checklocksexclude:e.mu
func (e *epoller) add(id string, cgx any) error {
	cg, ok := cgx.(cgroups.Cgroup)
	if !ok {
		return fmt.Errorf("expected cgroups.Cgroup, got: %T", cgx)
	}
	fd, err := cg.OOMEventFD()
	if err != nil {
		return err
	}
	// process reads the eventfd while holding e.mu, so the read must not
	// block. containerd/cgroups creates the eventfd in blocking mode.
	if err := unix.SetNonblock(int(fd), true); err != nil {
		unix.Close(int(fd))
		return fmt.Errorf("set OOM eventfd non-blocking: %w", err)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	// Tokens only repeat after 2^32 registrations; skip any still in use.
	token := e.nextToken
	for {
		if _, used := e.set[token]; !used {
			break
		}
		token++
	}
	e.nextToken = token + 1
	event := unix.EpollEvent{
		Fd:     int32(token),
		Events: unix.EPOLLHUP | unix.EPOLLIN | unix.EPOLLERR,
	}
	if err := unix.EpollCtl(e.fd, unix.EPOLL_CTL_ADD, int(fd), &event); err != nil {
		unix.Close(int(fd))
		return err
	}
	e.set[token] = &item{
		id: id,
		cg: cg,
		fd: fd,
	}
	return nil
}

// isOOM is not implemented for cgroups v1. The epoll-based eventfd
// mechanism used in v1 provides direct kernel notification and is not subject
// to the same race condition as v2's inotify-based EventChan.
func (e *epoller) isOOM(id string) oomStatus {
	return oomNotKilled
}

// remove implements oomPoller.remove. It unregisters and closes the OOM
// eventfd of the container with the given id.
//
// +checklocksexclude:e.mu
func (e *epoller) remove(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for token, i := range e.set {
		if i.id == id {
			e.removeLocked(token)
		}
	}
}

// removeLocked unregisters the eventfd with the given token and closes it.
//
// +checklocks:e.mu
func (e *epoller) removeLocked(token uint32) {
	i := e.set[token]
	delete(e.set, token)
	if err := unix.EpollCtl(e.fd, unix.EPOLL_CTL_DEL, int(i.fd), nil); err != nil {
		// Closing the eventfd removes it from the epoll set anyway.
		log.L.WithError(err).Debugf("cgroups: failed to remove OOM eventfd %d from epoll, id: %q", i.fd, i.id)
	}
	unix.Close(int(i.fd))
}

// process handles an epoll event for the eventfd with the given token.
//
// +checklocksexclude:e.mu
func (e *epoller) process(ctx context.Context, token uint32) {
	e.mu.Lock()
	i, ok := e.set[token]
	if !ok {
		// The eventfd was removed after epoll_wait returned the event.
		e.mu.Unlock()
		return
	}
	// Read while holding e.mu, so that remove cannot close the eventfd, and
	// another file reuse its number, in between.
	flush(i.fd)
	e.mu.Unlock()

	if i.cg.State() == cgroups.Deleted {
		e.mu.Lock()
		if e.set[token] == i {
			e.removeLocked(token)
		}
		e.mu.Unlock()
		return
	}
	if err := e.publisher.Publish(ctx, runtime.TaskOOMEventTopic, &TaskOOM{
		ContainerID: i.id,
	}); err != nil {
		// Not fatal, as in runscService.forward: the publisher has already
		// queued the event for retry.
		log.L.WithError(err).Warningf("Failed to publish OOM event, id: %q", i.id)
	}
}

func flush(fd uintptr) error {
	var buf [8]byte
	_, err := unix.Read(int(fd), buf[:])
	return err
}
