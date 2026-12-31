//go:build darwin

package fdnotifier

import (
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/waiter"
)

func pipePair(t *testing.T) (r, w int32, closeEnd func(int32)) {
	t.Helper()
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatalf("pipe: %v", err)
	}
	closeEnd = func(fd int32) {
		for i, open := range fds {
			if int(fd) == open {
				if err := unix.Close(open); err != nil {
					t.Errorf("close(%d): %v", open, err)
				}
				fds[i] = -1
				return
			}
		}
	}
	r, w = int32(fds[0]), int32(fds[1])
	t.Cleanup(func() { closeEnd(r); closeEnd(w) })
	return r, w, closeEnd
}

// TestPollTranslatesLinuxBitsToDarwin polls real pipes with the Linux-format
// masks of the waiter package. EventWrNorm is 0x100 in that format. macOS reads
// 0x100 as POLLWRBAND, so an untranslated mask never reports a writable pipe.
func TestPollTranslatesLinuxBitsToDarwin(t *testing.T) {
	r, w, closeEnd := pipePair(t)

	if got := NonBlockingPoll(w, waiter.EventWrNorm); got != waiter.EventWrNorm {
		t.Errorf("poll of a writable pipe for EventWrNorm = %#x, want %#x", got, waiter.EventWrNorm)
	}
	if got, want := NonBlockingPoll(w, waiter.WritableEvents), waiter.WritableEvents; got != want {
		t.Errorf("poll of a writable pipe for WritableEvents = %#x, want %#x", got, want)
	}
	if got := NonBlockingPoll(r, waiter.ReadableEvents); got != 0 {
		t.Errorf("poll of an empty pipe for ReadableEvents = %#x, want 0", got)
	}

	if _, err := unix.Write(int(w), []byte("x")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := NonBlockingPoll(r, waiter.EventIn); got != waiter.EventIn {
		t.Errorf("poll of a pipe with data for EventIn = %#x, want %#x", got, waiter.EventIn)
	}
	// A request for EventRdHUp must not make the system reject the poll.
	if got := NonBlockingPoll(r, waiter.EventIn|waiter.EventRdHUp); got&waiter.EventIn == 0 {
		t.Errorf("poll with EventRdHUp lost EventIn: %#x", got)
	}

	closeEnd(w)
	if got := NonBlockingPoll(r, waiter.EventIn); got&waiter.EventHUp == 0 {
		t.Errorf("poll after the writer closed = %#x, want EventHUp", got)
	}
	if got := NonBlockingPoll(r, waiter.EventHUp); got != waiter.EventHUp {
		t.Errorf("HUP-only poll after the writer closed = %#x, want EventHUp", got)
	}
}

func TestDarwinPollMaskRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mask    waiter.EventMask
		wantReq int16
	}{
		{"in", waiter.EventIn, darwinPollIn},
		{"out and write normal share one bit", waiter.EventOut | waiter.EventWrNorm, darwinPollOut},
		{"write normal", waiter.EventWrNorm, darwinPollOut},
		{"read normal", waiter.EventRdNorm, darwinPollRdNorm},
		{"read hang-up has no bit", waiter.EventRdHUp, 0},
	} {
		if got := toDarwinPoll(tc.mask); got != tc.wantReq {
			t.Errorf("%s: toDarwinPoll(%#x) = %#x, want %#x", tc.name, tc.mask, got, tc.wantReq)
		}
	}
	if got, want := fromDarwinPoll(darwinPollOut, waiter.WritableEvents), waiter.WritableEvents; got != want {
		t.Errorf("fromDarwinPoll(POLLOUT) = %#x, want %#x", got, want)
	}
	if got := fromDarwinPoll(0x100, waiter.EventWrNorm); got != 0 {
		t.Errorf("fromDarwinPoll(POLLWRBAND) = %#x, want 0: the bit is not EventWrNorm", got)
	}
}

// Use a separate kqueue without a worker so tests can hold a real batch across
// registration changes and inspect idle and already-ready filters without sleeps.
func testNotifier(t *testing.T) *notifier {
	t.Helper()
	kq, err := unix.Kqueue()
	if err != nil {
		t.Fatalf("kqueue: %v", err)
	}
	t.Cleanup(func() { unix.Close(kq) })
	return &notifier{kq: kq, fdMap: make(map[int32]*fdInfo)}
}

func readyBatch(t *testing.T, n *notifier) []kqueueEvent {
	t.Helper()
	var events [16]kqueueEvent
	for {
		count, err := kevent(n.kq, nil, events[:], &unix.Timespec{})
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			t.Fatalf("kevent: %v", err)
		}
		return events[:count]
	}
}

func writeByte(t *testing.T, fd int32) {
	t.Helper()
	if n, err := unix.Write(int(fd), []byte("x")); n != 1 || err != nil {
		t.Fatalf("write(%d) = %d, %v", fd, n, err)
	}
}

func readByte(t *testing.T, fd int32) {
	t.Helper()
	var b [1]byte
	if n, err := unix.Read(int(fd), b[:]); n != 1 || err != nil {
		t.Fatalf("read(%d) = %d, %v", fd, n, err)
	}
}

func TestKqueueInterestChangesDoNotRearmUnchangedFilters(t *testing.T) {
	socks, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(socks[0])
	defer unix.Close(socks[1])
	fd, peer := int32(socks[0]), int32(socks[1])
	n := testNotifier(t)
	var q waiter.Queue
	var got waiter.EventMask
	read := waiter.NewFunctionEntry(waiter.ReadableEvents, func(mask waiter.EventMask) { got |= mask })
	write := waiter.NewFunctionEntry(waiter.WritableEvents, func(mask waiter.EventMask) { got |= mask })
	q.EventRegister(&write)
	if err := n.addFD(fd, &q); err != nil {
		t.Fatal(err)
	}
	expect := func(want waiter.EventMask) {
		t.Helper()
		got = 0
		events := readyBatch(t, n)
		if want == 0 && len(events) != 0 {
			t.Fatalf("unexpected kqueue events while readiness has not changed: %+v", events)
		}
		n.notify(events)
		if got != want {
			t.Fatalf("notified %#x, want %#x (events %+v)", got, want, events)
		}
	}
	update := func() {
		t.Helper()
		if err := n.updateFD(fd); err != nil {
			t.Fatal(err)
		}
	}
	expect(waiter.WritableEvents)
	update()
	expect(0)
	q.EventRegister(&read)
	update()
	expect(0)
	writeByte(t, peer)
	expect(waiter.ReadableEvents)
	q.EventUnregister(&write)
	update()
	expect(0)
	readByte(t, fd)
	writeByte(t, peer)
	expect(waiter.ReadableEvents)
}

func TestKqueueRejectsStaleBatches(t *testing.T) {
	for _, reuse := range []bool{false, true} {
		name := "filter re-registration"
		if reuse {
			name = "descriptor reuse"
		}
		t.Run(name, func(t *testing.T) {
			r, w, _ := pipePair(t)
			n := testNotifier(t)
			var q, replacement waiter.Queue
			var calls int
			makeEntry := func() waiter.Entry {
				return waiter.NewFunctionEntry(waiter.EventIn, func(waiter.EventMask) { calls++ })
			}
			oldEntry := makeEntry()
			q.EventRegister(&oldEntry)
			if err := n.addFD(r, &q); err != nil {
				t.Fatal(err)
			}
			writeByte(t, w)
			stale := readyBatch(t, n)
			if len(stale) != 1 {
				t.Fatalf("expected one pending read event, got %+v", stale)
			}
			newEntry := makeEntry()
			if reuse {
				n.removeFD(r)
				newR, newW, _ := pipePair(t)
				if err := unix.Dup2(int(newR), int(r)); err != nil {
					t.Fatal(err)
				}
				w = newW
				replacement.EventRegister(&newEntry)
				if err := n.addFD(r, &replacement); err != nil {
					t.Fatal(err)
				}
			} else {
				readByte(t, r)
				q.EventUnregister(&oldEntry)
				if err := n.updateFD(r); err != nil {
					t.Fatal(err)
				}
				q.EventRegister(&newEntry)
				if err := n.updateFD(r); err != nil {
					t.Fatal(err)
				}
			}
			if n.notify(stale) || calls != 0 {
				t.Fatal("old readiness was dispatched after re-registration")
			}
			writeByte(t, w)
			if !n.notify(readyBatch(t, n)) || calls != 1 {
				t.Fatalf("live event caused %d notifications, want 1", calls)
			}
		})
	}
}

func TestKqueueReportsPipeStatusWithoutReadWriteInterest(t *testing.T) {
	for _, tc := range []struct {
		name string
		mask waiter.EventMask
	}{
		{"writer closed", waiter.EventHUp},
		{"reader closed", waiter.EventErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, w, closeEnd := pipePair(t)
			fd, peer := r, w
			if tc.mask == waiter.EventErr {
				fd, peer = w, r
			}
			n := testNotifier(t)
			var q waiter.Queue
			var got waiter.EventMask
			entry := waiter.NewFunctionEntry(waiter.EventHUp|waiter.EventErr, func(mask waiter.EventMask) { got |= mask })
			q.EventRegister(&entry)
			if err := n.addFD(fd, &q); err != nil {
				t.Fatal(err)
			}
			if n.notify(readyBatch(t, n)) {
				t.Fatal("open pipe signaled hangup or error")
			}
			closeEnd(peer)
			n.notify(readyBatch(t, n))
			if got != tc.mask {
				t.Errorf("notified %#x after close, want %#x", got, tc.mask)
			}
			if got := NonBlockingPoll(fd, waiter.EventHUp|waiter.EventErr); got != tc.mask {
				t.Errorf("poll after close = %#x, want %#x", got, tc.mask)
			}
			if events := readyBatch(t, n); len(events) != 0 {
				t.Fatalf("kqueue reissued EOF with no state change: %+v", events)
			}
		})
	}
}

func TestKqueuePipeEOFSeparatesReadiness(t *testing.T) {
	for _, tc := range []struct {
		name   string
		writer bool
		data   bool
		full   bool
		want   waiter.EventMask
	}{
		{name: "empty read end", want: waiter.EventHUp},
		{name: "read end with buffered data", data: true, want: waiter.EventHUp | waiter.ReadableEvents},
		{name: "empty write end", writer: true, want: waiter.EventErr},
		{name: "full write end", writer: true, full: true, want: waiter.EventErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, w, closeEnd := pipePair(t)
			fd, peer := r, w
			if tc.writer {
				fd, peer = w, r
			}
			if tc.full {
				if err := unix.SetNonblock(int(w), true); err != nil {
					t.Fatal(err)
				}
				var b [4096]byte
				for filled := 0; ; {
					n, err := unix.Write(int(w), b[:])
					if err == unix.EAGAIN {
						break
					}
					filled += n
					if err != nil || n <= 0 || filled > 2<<20 {
						t.Fatalf("filling pipe: write = %d, %v; total = %d", n, err, filled)
					}
				}
			}
			n := testNotifier(t)
			const requested = waiter.ReadableEvents | waiter.WritableEvents | waiter.EventHUp | waiter.EventErr
			var q waiter.Queue
			var got waiter.EventMask
			entry := waiter.NewFunctionEntry(requested, func(mask waiter.EventMask) { got |= mask })
			q.EventRegister(&entry)
			if err := n.addFD(fd, &q); err != nil {
				t.Fatal(err)
			}
			// Check the live state before the reader closes and discards
			// the buffer. A full pipe has no initial writable edge.
			n.notify(readyBatch(t, n))
			var live waiter.EventMask
			if tc.writer && !tc.full {
				live = waiter.WritableEvents
			}
			if got != live {
				t.Errorf("kqueue notification before peer close = %#x, want %#x", got, live)
			}
			if got := NonBlockingPoll(fd, requested); got != live {
				t.Errorf("poll before peer close = %#x, want %#x", got, live)
			}
			got = 0
			if tc.data {
				writeByte(t, w)
			}
			closeEnd(peer)
			n.notify(readyBatch(t, n))
			if got != tc.want {
				t.Errorf("kqueue notification after peer close = %#x, want %#x", got, tc.want)
			}
			if got := NonBlockingPoll(fd, requested); got != tc.want {
				t.Errorf("poll after peer close = %#x, want %#x", got, tc.want)
			}
			if tc.data {
				readByte(t, r)
				if got := NonBlockingPoll(r, requested); got != waiter.EventHUp {
					t.Errorf("poll after draining the last byte = %#x, want only HUP", got)
				}
			}
		})
	}
}

func TestKqueuePauseAllowsRegistrationAndDefersWakeup(t *testing.T) {
	r, w, _ := pipePair(t)
	var q waiter.Queue
	entry, ch := waiter.NewChannelEntry(waiter.EventIn)
	q.EventRegister(&entry)
	Pause()
	paused := true
	defer func() {
		if paused {
			Resume()
		}
	}()
	if err := AddFD(r, &q); err != nil {
		t.Fatal(err)
	}
	defer RemoveFD(r)
	writeByte(t, w)
	select {
	case <-ch:
		t.Fatal("received an event while paused")
	case <-time.After(30 * time.Millisecond):
	}
	Resume()
	paused = false
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("pending event was not delivered after resume")
	}
}
