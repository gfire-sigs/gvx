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

package panel

import (
	"context"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The functions and the numbers of user32 that move a window.
var (
	user32           = windows.NewLazySystemDLL("user32.dll")
	setThreadDPI     = user32.NewProc("SetThreadDpiAwarenessContext")
	findWindow       = user32.NewProc("FindWindowW")
	activeWindow     = user32.NewProc("GetForegroundWindow")
	getWindowRect    = user32.NewProc("GetWindowRect")
	setWindowPos     = user32.NewProc("SetWindowPos")
	showWindow       = user32.NewProc("ShowWindowAsync")
	perMonitorAware2 = ^uintptr(3) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
	topmost          = ^uintptr(0) // HWND_TOPMOST
	notTopmost       = ^uintptr(1) // HWND_NOTOPMOST
)

// The flags for SetWindowPos.
const (
	keepSize  = 0x1           // SWP_NOSIZE
	keepPlace = 0x2           // SWP_NOMOVE
	keepOrder = 0x4           // SWP_NOZORDER
	quiet     = 0x10 | 0x4000 // SWP_NOACTIVATE and SWP_ASYNCWINDOWPOS
)

// mover returns the function that moves the window with a title to at. scale is the number of
// pixels for each device-independent pixel on the monitor, and viewer is the process of the
// viewer. The page can move its window only on one monitor, and its new window can take the
// keyboard focus. This function reaches each monitor, and it gives the focus back.
//
// The first window of a browser is large, and it would reach the next monitor. So the
// function also cuts the window. The page then gives it the exact size.
func mover(at Rect, scale float64, viewer int) func(ctx context.Context, title string) {
	if setThreadDPI.Find() != nil {
		return nil
	}
	pixels := func(v float64) int { return int(v * scale) }
	x, y, w, h := pixels(at.X), pixels(at.Y), pixels(at.W+frame), pixels(at.H+frame)
	return func(ctx context.Context, title string) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		// Without this context Windows can change the pixel coordinates.
		if before, _, _ := setThreadDPI.Call(perMonitorAware2); before != 0 {
			defer setThreadDPI.Call(before)
		}
		window := find(ctx, title)
		if window == 0 || ctx.Err() != nil {
			return
		}
		move(ctx, window, viewer, x, y, w, h)
		// Edge takes the focus again 0.2 s after its new window lost it.
		ticks := time.NewTicker(20 * time.Millisecond)
		defer ticks.Stop()
		focus := true
		for range 25 {
			select {
			case <-ctx.Done():
				return
			case <-ticks.C:
			}
			active, _, _ := activeWindow.Call()
			if active == window && !focus {
				move(ctx, window, viewer, x, y, w, h)
			}
			focus = active == window
		}
	}
}

// find returns the window with a title, or 0. The browser shows a new title a short time later.
func find(ctx context.Context, title string) uintptr {
	name, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return 0
	}
	ticks := time.NewTicker(20 * time.Millisecond)
	defer ticks.Stop()
	for range 100 {
		if ctx.Err() != nil {
			return 0
		}
		if window, _, _ := findWindow.Call(0, uintptr(unsafe.Pointer(name))); window != 0 {
			return window
		}
		select {
		case <-ctx.Done():
			return 0
		case <-ticks.C:
		}
	}
	return 0
}

// move moves the frame of a window to the pixel x, y of the desktop, and it cuts the window to the
// size w, h. When the active window hides, Windows gives the focus to the window behind it. The
// thread of the window does these steps, because else the hidden window keeps the focus.
//
// While the user works in the viewer, Windows opens the window of a browser below the viewer. So
// the window comes above the viewer, and it is a topmost window for a moment, because it has no
// focus. The window stays below another program in which the user works. But a busy viewer can take
// the focus late, so the window also comes up when no other window has the focus in time.
func move(ctx context.Context, window uintptr, viewer, x, y, w, h int) {
	var outer, inner windows.Rect
	if ok, _, _ := getWindowRect.Call(window, uintptr(unsafe.Pointer(&outer))); ok == 0 {
		return // the window is closed
	}
	// The window has an invisible border around its frame.
	err := windows.DwmGetWindowAttribute(windows.HWND(window), windows.DWMWA_EXTENDED_FRAME_BOUNDS, unsafe.Pointer(&inner), uint32(unsafe.Sizeof(inner)))
	if err == nil {
		x, y = x-int(inner.Left-outer.Left), y-int(inner.Top-outer.Top)
	}
	w, h = min(w, int(outer.Right-outer.Left)), min(h, int(outer.Bottom-outer.Top))
	showWindow.Call(window, windows.SW_HIDE)
	for range 2 { // on a monitor with another scale, Windows changes the size after the first step
		setWindowPos.Call(window, 0, uintptr(x), uintptr(y), uintptr(w), uintptr(h), quiet|keepOrder)
	}
	if p := activeProcess(ctx, window); ctx.Err() == nil && (p == viewer || p == 0) {
		setWindowPos.Call(window, topmost, 0, 0, 0, 0, quiet|keepPlace|keepSize)
		setWindowPos.Call(window, notTopmost, 0, 0, 0, 0, quiet|keepPlace|keepSize)
	}
	showWindow.Call(window, windows.SW_SHOWNA)
}

// activeProcess returns the process of the window in which the user works, or 0. It waits until
// the window hidden loses the focus, for at most 0.5 s.
func activeProcess(ctx context.Context, hidden uintptr) int {
	ticks := time.NewTicker(20 * time.Millisecond)
	defer ticks.Stop()
	for range 25 {
		if active, _, _ := activeWindow.Call(); active != 0 && active != hidden {
			return owner(active)
		}
		select {
		case <-ctx.Done():
			return 0
		case <-ticks.C:
		}
	}
	return 0
}

// owner returns the process of a window.
func owner(window uintptr) int {
	var process uint32
	windows.GetWindowThreadProcessId(windows.HWND(window), &process)
	return int(process)
}
