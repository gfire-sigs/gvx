//go:build darwin

package fdnotifier

import (
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/waiter"
)

// The poll(2) event bits of macOS. They differ from the Linux bits that the
// waiter package uses: POLLWRNORM is POLLOUT, and POLLWRBAND is 0x100. The
// system has no POLLRDHUP.
const (
	darwinPollIn     = 0x1
	darwinPollPri    = 0x2
	darwinPollOut    = 0x4
	darwinPollErr    = 0x8
	darwinPollHUp    = 0x10
	darwinPollRdNorm = 0x40

	darwinFIONREAD = 0x4004667f // _IOR('f', 127, int) in <sys/filio.h>.
	darwinPIPEBUF  = 512        // PIPE_BUF in <sys/syslimits.h>.
)

// toDarwinPoll translates the events that a caller asks for into macOS poll(2)
// bits. EventRdHUp has no macOS bit, so it is not requested.
func toDarwinPoll(mask waiter.EventMask) int16 {
	var ev int16
	if mask&waiter.EventIn != 0 {
		ev |= darwinPollIn
	}
	if mask&waiter.EventPri != 0 {
		ev |= darwinPollPri
	}
	if mask&(waiter.EventOut|waiter.EventWrNorm) != 0 {
		ev |= darwinPollOut
	}
	if mask&waiter.EventRdNorm != 0 {
		ev |= darwinPollRdNorm
	}
	return ev
}

// fromDarwinPoll translates macOS revents into waiter events. A readiness bit
// reports every requested event that shares the bit, as Linux does for
// POLLOUT with POLLWRNORM. EventErr and EventHUp report without a request.
func fromDarwinPoll(revents int16, mask waiter.EventMask) waiter.EventMask {
	var out waiter.EventMask
	if revents&darwinPollIn != 0 {
		out |= mask & waiter.EventIn
	}
	if revents&darwinPollPri != 0 {
		out |= mask & waiter.EventPri
	}
	if revents&darwinPollOut != 0 {
		out |= mask & (waiter.EventOut | waiter.EventWrNorm)
	}
	if revents&darwinPollRdNorm != 0 {
		out |= mask & waiter.EventRdNorm
	}
	if revents&darwinPollErr != 0 {
		out |= waiter.EventErr
	}
	if revents&darwinPollHUp != 0 {
		out |= waiter.EventHUp
	}
	return out
}

// NonBlockingPoll polls the given FD in non-blocking fashion.
func NonBlockingPoll(fd int32, mask waiter.EventMask) waiter.EventMask {
	events := toDarwinPoll(mask)
	if events == 0 {
		// Darwin's poll needs a filter to detect EOF. Linux reports HUP
		// even with no read/write interest.
		events = darwinPollHUp
	}
	e := struct {
		fd      int32
		events  int16
		revents int16
	}{
		fd:     fd,
		events: events,
	}
	for {
		n, _, err := unix.RawSyscall(unix.SYS_POLL, uintptr(unsafe.Pointer(&e)), 1, 0)
		if err == unix.EINTR {
			continue
		}
		if err != 0 {
			return mask
		}
		if n == 0 {
			return 0
		}
		out := fromDarwinPoll(e.revents, mask)
		if out&waiter.EventHUp != 0 {
			out = pollPipeEOF(int(fd), mask, out)
		}
		return out
	}
}

func pollPipeEOF(fd int, requested, out waiter.EventMask) waiter.EventMask {
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFIFO {
		return out
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		return out
	}
	if flags&unix.O_ACCMODE == unix.O_WRONLY {
		// Darwin poll suppresses POLLOUT at EOF regardless of available
		// space. Linux checks space independently and uses ERR, not HUP.
		out = waiter.EventErr
		if requested&waiter.WritableEvents != 0 && pipeWriteSpaceAtEOF(fd, &stat, nil) >= darwinPIPEBUF {
			out |= requested & waiter.WritableEvents
		}
	} else if out&waiter.ReadableEvents != 0 {
		// Darwin poll reports requested read bits even for a drained pipe.
		// FIONREAD also works for named FIFOs, whose stat size is unrelated
		// to the current amount of buffered data.
		if bytes, err := unix.IoctlGetInt(fd, darwinFIONREAD); err == nil && bytes == 0 {
			out &^= waiter.ReadableEvents
		}
	}
	return out
}

func pipeWriteSpaceAtEOF(fd int, stat *unix.Stat_t, event *kqueueEvent) int64 {
	if stat.Dev == 0 {
		// XNU discards the anonymous pipe's reader buffer at disconnect.
		// fstat then reports size zero and a default capacity, and the
		// write filter reports data zero. Neither reflects the last real
		// occupancy, which external readers and writers can change until
		// close. Report ERR without guessing that space was available.
		return 0
	}
	// Named FIFOs are socket-backed on Darwin. Their write filter reports
	// space even at EOF, unlike poll and unlike the anonymous pipe filter.
	if event != nil {
		return event.data
	}
	kq, err := unix.Kqueue()
	if err != nil {
		return 0
	}
	defer unix.Close(kq)
	change := [...]kqueueEvent{{ident: uint64(fd), filter: unix.EVFILT_WRITE, flags: unix.EV_ADD | unix.EV_ONESHOT}}
	var events [1]kqueueEvent
	for {
		count, err := kevent(kq, change[:], events[:], &unix.Timespec{})
		if err == unix.EINTR {
			continue
		}
		if err != nil || count == 0 || events[0].flags&unix.EV_ERROR != 0 {
			return 0
		}
		return events[0].data
	}
}
