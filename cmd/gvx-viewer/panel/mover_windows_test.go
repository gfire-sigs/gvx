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
	"crypto/rand"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// openWindow opens a window with a size in pixels and returns it. The user does not see the window,
// because it is fully transparent. The window has the usual border, and it takes no focus.
func openWindow(t *testing.T, title string, w, h uintptr) uintptr {
	class, err := windows.UTF16PtrFromString("STATIC")
	if err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(title)
	if err != nil {
		t.Fatal(err)
	}
	const (
		layered = 0x08080080 // WS_EX_NOACTIVATE, WS_EX_LAYERED, and WS_EX_TOOLWINDOW
		visible = 0x10cf0000 // WS_VISIBLE and WS_OVERLAPPEDWINDOW
		alpha   = 0x2        // LWA_ALPHA
		quit    = 0x12       // WM_QUIT
	)
	opened, closed := make(chan uintptr), make(chan struct{})
	var thread uint32
	go func() {
		defer close(closed)
		runtime.LockOSThread() // the thread ends with the function, and the window with the thread
		setThreadDPI.Call(perMonitorAware2)
		thread = windows.GetCurrentThreadId()
		window, _, _ := user32.NewProc("CreateWindowExW").Call(layered, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(name)), visible, 300, 200, w, h, 0, 0, 0, 0)
		user32.NewProc("SetLayeredWindowAttributes").Call(window, 0, 0, alpha)
		opened <- window
		var message [6]uintptr // it is as large as a MSG
		next, send := user32.NewProc("GetMessageW"), user32.NewProc("DispatchMessageW")
		for more, _, _ := next.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0); int32(more) > 0; more, _, _ = next.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0) {
			send.Call(uintptr(unsafe.Pointer(&message)))
		}
	}()
	window := <-opened
	t.Cleanup(func() {
		user32.NewProc("PostThreadMessageW").Call(uintptr(thread), quit, 0, 0)
		<-closed
	})
	if window == 0 {
		t.Fatal("Windows opened no window")
	}
	return window
}

// above reports whether the window a is above the window b.
func above(a, b uintptr) bool {
	for a != 0 && a != b {
		a, _, _ = user32.NewProc("GetWindow").Call(a, 2) // GW_HWNDNEXT
	}
	return a != 0
}

// The mover waits for some time until its hidden window loses the focus, because it must know the
// program in which the user works.
func TestActiveProcess(t *testing.T) {
	active, _, _ := activeWindow.Call()
	began := time.Now()
	got := activeProcess(t.Context(), active)
	wait := time.Since(began)
	if now, _, _ := activeWindow.Call(); active == 0 || now != active {
		t.Skip("the user works in no window, or the window changed")
	}
	if got != 0 || wait < 400*time.Millisecond {
		t.Errorf("the active process is %d after %v, want 0 after 0.5 s", got, wait)
	}
}

// The mover finds the window by its title, and it gives the frame of the window its place. It
// makes a large window smaller, but it keeps a small one. While the user works in the viewer, the
// window comes above the other windows, but it does not stay there. While the user works in another
// program, the window stays below the other windows.
func TestMover(t *testing.T) {
	active, _, _ := activeWindow.Call()
	if active == 0 {
		t.Skip("the user works in no window")
	}
	for _, tt := range []struct {
		name               string
		w, h, wantW, wantH int32
		viewer             int
		above              bool
	}{
		{"a large window beside the viewer", 1000, 700, 510, 560, owner(active), true},
		{"a small window beside another program", 480, 500, 480, 500, -1, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			title := "gvx test " + rand.Text()
			window := openWindow(t, title, uintptr(tt.w), uintptr(tt.h))
			other := openWindow(t, "gvx test", 600, 500)
			setWindowPos.Call(window, other, 0, 0, 0, 0, quiet|keepSize|keepPlace) // below the other window
			mover(Rect{X: 100, Y: 60, W: 360, H: 400}, 1.25, tt.viewer)(t.Context(), title)
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			before, _, _ := setThreadDPI.Call(perMonitorAware2)
			defer setThreadDPI.Call(before)
			var outer, inner windows.Rect
			getWindowRect.Call(window, uintptr(unsafe.Pointer(&outer)))
			if err := windows.DwmGetWindowAttribute(windows.HWND(window), windows.DWMWA_EXTENDED_FRAME_BOUNDS, unsafe.Pointer(&inner), uint32(unsafe.Sizeof(inner))); err != nil {
				t.Fatal(err)
			}
			if inner.Left != 125 || inner.Top != 75 {
				t.Errorf("the frame is at %d,%d, want 125,75", inner.Left, inner.Top)
			}
			if w, h := outer.Right-outer.Left, outer.Bottom-outer.Top; w != tt.wantW || h != tt.wantH {
				t.Errorf("the size is %dx%d, want %dx%d", w, h, tt.wantW, tt.wantH)
			}
			if !windows.IsWindowVisible(windows.HWND(window)) {
				t.Error("the window is hidden")
			}
			if got := above(window, other); got != tt.above {
				t.Errorf("the window is above the other window: %t, want %t", got, tt.above)
			}
			if style, _, _ := user32.NewProc("GetWindowLongW").Call(window, ^uintptr(19)); style&0x8 != 0 { // GWL_EXSTYLE, WS_EX_TOPMOST
				t.Error("the window stays above all other windows")
			}
		})
	}
}
