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

package gvx

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"sync"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/sentry/devices/input"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const (
	// touchRate is the number of touch frames for each second that a sandbox accepts.
	touchRate = 240
	// touchBurst is the number of touch frames that a sandbox accepts at one time.
	touchBurst = 60
	// touchNodeDir is the folder of the nodes of the input devices in the guest.
	touchNodeDir = "/dev/input/"
	// touchNodePerm is the permission bits of the node.
	touchNodePerm = 0o660
	// touchNodeMode is the mode of the node: a character device with touchNodePerm.
	touchNodeMode = linux.S_IFCHR | touchNodePerm
	// touchNodeUID is the owner of the node.
	touchNodeUID = 0
	// touchNodeGID is the group input of the Android image.
	touchNodeGID = 1004
)

// The limits of the wire format are the limits of the touch screen. A compile
// error shows a difference. Each pair of arrays has a negative length when its
// two numbers differ, so only equal numbers compile.
var (
	_ [control.TouchMaxContacts - input.TouchSlots]struct{}
	_ [input.TouchSlots - control.TouchMaxContacts]struct{}
	_ [control.TouchMaxCoordinate - input.TouchMax]struct{}
	_ [input.TouchMax - control.TouchMaxCoordinate]struct{}
)

// inputTouch is the touch state of one sandbox. The Sandbox holds it by value, so
// two sandboxes in one process have two screens and two rate limits. The zero
// value is ready for use.
//
// The request path takes the token of the bucket first. Then it waits for order,
// and it holds order for all guest work. No code holds the lock of the bucket
// and order at one time.
type inputTouch struct {
	// bucket limits the rate of the requests.
	bucket touchBucket

	// order admits one request at a time to the guest work: the first request,
	// the node, and the frames. A waiting request leaves it with its context.
	order touchOrder
	// screen is the touch screen. It is nil until the first request that finds a
	// kernel. Only the holder of order reads or writes it.
	screen *input.TouchScreen
}

// touchOrder is a lock that a waiter leaves when its context ends. A mutex has no
// such wait, so one request that sticks in the guest would block every later
// request for ever. The zero value is ready for use.
type touchOrder struct {
	once sync.Once
	// slot holds one value while a request has the lock.
	slot chan struct{}
}

// acquire takes the lock. It returns the error of ctx when ctx ends first. A
// context that has ended gives up at once, also when the lock is free.
func (o *touchOrder) acquire(ctx context.Context) error {
	o.once.Do(func() { o.slot = make(chan struct{}, 1) })
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case o.slot <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// release gives the lock back. Only the holder calls it.
func (o *touchOrder) release() { <-o.slot }

// touchGuest is the part of a running guest that one request needs. The handler
// builds it from the kernel. A test builds it from a VFS.
type touchGuest struct {
	// ctx is a Sentry context with the root and the mount namespace of the guest.
	ctx gvcontext.Context
	// vfsObj is the VFS of the guest.
	vfsObj *vfs.VirtualFilesystem
	// creds are the root credentials that make the node.
	creds *auth.Credentials
	// root is the root of the guest. The caller holds a reference to it.
	root vfs.VirtualDentry
	// clock gives the time of the records of the screen.
	clock evdev.Clock
}

// touchBucket is a token bucket. It holds at most touchBurst tokens and gains
// touchRate tokens for each second. One request takes one token.
type touchBucket struct {
	mu sync.Mutex
	// now is the clock of the bucket. A nil value means time.Now. A test sets it
	// before the first call of allow.
	now func() time.Time
	// started is true after the first call of allow.
	started bool // +checklocks:mu
	// tokens is the number of tokens at last.
	tokens float64 // +checklocks:mu
	// last is the time of the last call of allow.
	last time.Time // +checklocks:mu
}

// allow takes one token and reports whether the bucket had one. The first call
// finds a full bucket. A clock that goes back adds no token.
func (b *touchBucket) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	clock := time.Now
	if b.now != nil {
		clock = b.now
	}
	now := clock()
	if !b.started {
		b.started = true
		b.tokens = touchBurst
	} else if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = min(touchBurst, b.tokens+elapsed.Seconds()*touchRate)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// handleInputTouch implements the method input.touch. It writes one frame of
// contacts into the touch screen of the sandbox. The result is the empty object.
func (s *Sandbox) handleInputTouch(ctx context.Context, stream *control.Stream, raw json.RawMessage) error {
	s.mu.Lock()
	androidDevices := s.cfg.AndroidDevices
	s.mu.Unlock()
	if !androidDevices {
		return control.NewError(control.CodeUnsupported, "the sandbox has no Android devices")
	}
	var req control.InputTouchRequest
	if err := decodeParams(raw, &req); err != nil {
		return err
	}
	err := s.inputTouch.serve(ctx, req.Contacts, func() (touchGuest, func(), error) {
		return s.openTouchGuest(ctx)
	})
	if err != nil {
		return err
	}
	return stream.Reply(struct{}{})
}

// openTouchGuest returns the guest of the active kernel and the function that
// releases it. It waits for the kernel as the other handlers do.
func (s *Sandbox) openTouchGuest(ctx context.Context) (touchGuest, func(), error) {
	k, _, err := s.activeKernelChecked(ctx)
	if err != nil {
		return touchGuest{}, nil, err
	}
	sctx := k.SupervisorContext()
	root, mntns, err := s.guestRoot(sctx, k)
	if err != nil {
		return touchGuest{}, nil, err
	}
	guest := touchGuest{
		ctx:    withGuestVFS(sctx, root, mntns),
		vfsObj: k.VFS(),
		creds:  auth.NewRootCredentials(k.RootUserNamespace()),
		root:   root,
		clock:  input.KernelClock(k),
	}
	return guest, func() {
		mntns.DecRef(sctx)
		root.DecRef(sctx)
	}, nil
}

// validateTouchFrame returns INVALID_ARGUMENT for a frame of more than
// control.TouchMaxContacts contacts, for a coordinate outside 0 to
// control.TouchMaxCoordinate, and for a repeated ID. It reads nothing but the
// frame, so the caller can run it before any other work.
func validateTouchFrame(contacts []control.TouchContact) error {
	if len(contacts) > control.TouchMaxContacts {
		return control.NewErrorf(control.CodeInvalidArgument, "a frame has at most %d contacts, the request has %d", control.TouchMaxContacts, len(contacts))
	}
	for i, c := range contacts {
		if c.X < 0 || c.X > control.TouchMaxCoordinate || c.Y < 0 || c.Y > control.TouchMaxCoordinate {
			return control.NewErrorf(control.CodeInvalidArgument, "the contact with the ID %d has a coordinate outside 0 to %d", c.ID, control.TouchMaxCoordinate)
		}
		for _, earlier := range contacts[:i] {
			if earlier.ID == c.ID {
				return control.NewErrorf(control.CodeInvalidArgument, "two contacts have the ID %d", c.ID)
			}
		}
	}
	return nil
}

// serve runs one request. It refuses a bad frame first, and such a request takes
// no token. It then takes a token of the bucket, gets the guest from openGuest,
// waits for order, and writes the frame. It calls the release function that
// openGuest returned when it is done. The wait for order ends with ctx.
func (t *inputTouch) serve(ctx context.Context, contacts []control.TouchContact, openGuest func() (touchGuest, func(), error)) error {
	if err := validateTouchFrame(contacts); err != nil {
		return err
	}
	if !t.bucket.allow() {
		return &control.ProtoError{
			Code:      control.CodeLimitExceeded,
			Message:   fmt.Sprintf("a sandbox accepts at most %d touch frames for each second", touchRate),
			Retryable: true,
		}
	}
	guest, release, err := openGuest()
	if err != nil {
		return err
	}
	defer release()
	frame := make([]input.Contact, len(contacts))
	for i, c := range contacts {
		frame[i] = input.Contact{ID: c.ID, X: c.X, Y: c.Y}
	}
	if err := t.order.acquire(ctx); err != nil {
		return err
	}
	defer t.order.release()
	return t.write(guest, frame)
}

// write makes the touch screen at the first call. While no client has the device
// open, it makes the node and gives a retryable BUSY. Otherwise it writes frame
// into the screen. The caller holds t.order.
func (t *inputTouch) write(g touchGuest, frame []input.Contact) error {
	if t.screen == nil {
		screen, err := input.Of(g.vfsObj).AddTouchScreen(g.ctx, g.clock)
		if err != nil {
			return control.NewErrorf(control.CodeInternal, "make the touch screen: %v", err)
		}
		t.screen = screen
	}
	if !t.screen.Opened() {
		if err := makeTouchNode(g, t.screen.Handle()); err != nil {
			return control.NewErrorf(control.CodeInternal, "make the node of the touch screen: %v", err)
		}
		return &control.ProtoError{
			Code:      control.CodeBusy,
			Message:   "the guest has not opened the touch screen",
			Retryable: true,
		}
	}
	switch err := t.screen.Frame(frame); {
	case err == nil:
		return nil
	case linuxerr.Equals(linuxerr.EINVAL, err):
		return control.NewErrorf(control.CodeInvalidArgument, "a coordinate is outside 0 to %d, or two contacts have one ID", control.TouchMaxCoordinate)
	default:
		return control.NewErrorf(control.CodeInternal, "write the touch frame: %v", err)
	}
}

// makeTouchNode makes the node of the touch screen in /dev/input of the guest.
// The init process of the image makes its input nodes in /dev. So the guest has
// no node in /dev/input for a device that the host makes.
//
// The node is a character device with the major of the event files and the minor
// of h. Its owner is root, its group is input, and its mode is 0660. One call of
// mknod makes it with that owner, because the credentials of the call hold the
// group input. A later change of the group would leave a gap. In that gap the node
// belongs to the group root, and the input reader of the guest could open it.
//
// After a new node, makeTouchNode reads it back. A guest folder can give the node
// another group, for example through its setgid bit. Then the call fails, so that
// later requests do not replace the node again and again.
//
// A node that exists and matches is kept. A node that differs in its type, its
// device numbers, its owner, its group, or its mode is removed and made again. The
// caller calls makeTouchNode only while no client has the device open, so the
// replaced node does not belong to an open device.
func makeTouchNode(g touchGuest, h *input.Handle) error {
	nodePath := touchNodeDir + h.EventName()
	if err := g.vfsObj.MkdirAllAt(g.ctx, path.Dir(nodePath), g.root, g.creds, &vfs.MkdirOptions{Mode: 0o755}, true /* mustBeDir */); err != nil {
		return fmt.Errorf("make the folder of %s: %w", nodePath, err)
	}
	nodeCreds := g.creds.Fork()
	// A file gets the filesystem owner and group of the creator, so both pairs are set.
	nodeCreds.EffectiveKUID, nodeCreds.FilesystemKUID = touchNodeUID, touchNodeUID
	nodeCreds.EffectiveKGID, nodeCreds.FilesystemKGID = touchNodeGID, touchNodeGID
	pop := &vfs.PathOperation{Root: g.root, Start: g.root, Path: fspath.Parse(nodePath)}
	opts := &vfs.MknodOptions{Mode: touchNodeMode, DevMajor: input.Major, DevMinor: h.Minor()}

	// The second round covers a node that the guest removes between the calls.
	for range 2 {
		err := g.vfsObj.MknodAt(g.ctx, nodeCreds, pop, opts)
		if err == nil {
			return verifyNewTouchNode(g, h, pop)
		}
		if !linuxerr.Equals(linuxerr.EEXIST, err) {
			return fmt.Errorf("make the node %s: %w", nodePath, err)
		}
		st, err := g.vfsObj.StatAt(g.ctx, g.creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		switch {
		case linuxerr.Equals(linuxerr.ENOENT, err):
			continue
		case err != nil:
			return fmt.Errorf("stat the node %s: %w", nodePath, err)
		case touchNodeMatches(st, h.Minor()):
			return nil
		}
		if err := g.vfsObj.UnlinkAt(g.ctx, g.creds, pop); err != nil && !linuxerr.Equals(linuxerr.ENOENT, err) {
			return fmt.Errorf("remove the wrong node %s: %w", nodePath, err)
		}
	}
	return fmt.Errorf("the node %s changes while it is made", nodePath)
}

// verifyNewTouchNode reads the node back that makeTouchNode made at pop for h. It
// returns an error when the node differs from the node that makeTouchNode makes.
func verifyNewTouchNode(g touchGuest, h *input.Handle, pop *vfs.PathOperation) error {
	nodePath := touchNodeDir + h.EventName()
	st, err := g.vfsObj.StatAt(g.ctx, g.creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		return fmt.Errorf("stat the new node %s: %w", nodePath, err)
	}
	if !touchNodeMatches(st, h.Minor()) {
		return fmt.Errorf("the new node %s has the owner %d:%d and the mode %#o", nodePath, st.UID, st.GID, st.Mode)
	}
	return nil
}

// touchNodeMatches reports whether st describes the node that makeTouchNode
// makes for the event file with the given minor.
func touchNodeMatches(st linux.Statx, minor uint32) bool {
	mode := uint32(st.Mode)
	return mode&linux.S_IFMT == linux.S_IFCHR &&
		mode&linux.PermissionsMask == touchNodePerm &&
		st.RdevMajor == input.Major &&
		st.RdevMinor == minor &&
		st.UID == touchNodeUID &&
		st.GID == touchNodeGID
}
