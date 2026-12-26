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

// Binary gvx-viewer shows and controls the screen of a guest over RFB (VNC).
// It draws with ggfx in a ggwd window.
//
// The flag -control PATH names the Unix control socket of the sandbox. PATH can
// start with unix:// or unix:, and the viewer removes that prefix. The viewer
// reads the token from the file with the path of the socket and the suffix
// .token, when that file exists. The viewer exits with the code 1 when it
// cannot connect, or when the socket does not allow input.touch. Without -android,
// the viewer sends no other request on the socket. With the flag -control, the
// window asks ggwd for touch events, and a touch makes no mouse event. Each change
// of the touches sends the full list of contacts to the touch screen of the
// sandbox, through the request input.touch on the socket. A touch never goes over
// RFB. The mouse and the keys still go over RFB. A touch that starts on the black
// border around the frame has no effect. When the window loses the focus or closes,
// the viewer lifts every touch. Without -control, the viewer asks for no touch
// events.
//
// The viewer sends a list again while the sandbox replies BUSY or LIMIT_EXCEEDED,
// for at most 10 seconds, and then drops that list. After any other error, the
// touch input stops: the viewer logs one line, and touches then have no effect
// for the rest of the session. The mouse and the keys still work.
//
// The flag -android turns the picture with the screen of an Android guest, so the
// user sees each app in its correct direction. Each click and each touch goes to
// the place that the user sees. The flag needs -control and a socket that allows
// exec and input.touch. The viewer runs getprop, dumpsys, and logcat in the guest.
//
// A change between portrait and landscape exchanges the width and the height of the
// window, unless the window has the new shape already. A window that is maximized,
// full screen, or minimized keeps its size. It takes the shape of the picture when it
// is normal again. The new size with the title bar is not above the work area of the
// monitor.
//
// With -android, the viewer can start before Android. It tries the screen
// connection each second, for at most 180 seconds. The title shows "Android starts"
// until the boot is complete, and the viewer drops each touch until then. For a
// guest that is not Android, the title tells it, and the picture does not turn. The
// viewer exits with the code 1 when the sandbox is paused at the start.
//
// When logcat ends or does not start eleven times in a row, the last rotation stays,
// and the title gives the reason. A run of logcat of 60 seconds starts the count
// again.
//
// With -android, the control panel opens in a second window beside the viewer. It has
// buttons for the keys, the rotation, a screenshot, and a recording. It also sets the size
// of the screen, the location, and the battery, and it pauses the sandbox. Each button runs
// commands in the guest through exec. The button Pause also needs lifecycle.pause, and
// without it the button stays off.
//
// The panel is a page in a browser of this computer. Chrome, Edge, Brave, and Vivaldi show it
// in a window without tabs, and so does Chromium on Linux and macOS. A browser that runs
// already comes first, because one more window needs less memory than one more browser.
// Without these browsers, the default browser shows the page.
//
// On Windows, the window without tabs opens beside the viewer, and the viewer keeps the focus. While
// the user works in another program, the window stays below that program. On another system, the new
// window can take the focus. There, the page moves its own window, and the browser or the desktop
// can refuse this. A zoom of the browser above 100 % makes the window larger, so the window can cover
// a part of the viewer. The default browser opens the page where it wants.
//
// The files go to the folder gvx in the folder for pictures of the user. On Windows,
// OneDrive can hold that folder, and it then uploads the files. The button for the size of
// the screen changes only the screen of Android. The screen connection keeps the size of
// its frame.
//
// The panel is another process of this program with the command "gvx-viewer panel". It serves
// the page on a loopback address. Each press on a button and each request for the state need a
// key, and the page gets this key one time. Another program of the same user can still use the
// panel. A browser extension that can read each page can do this too, and so can a program at
// the debugging port of the browser.
//
// The viewer starts the panel one time, when its window does not change. When Android is
// ready, the viewer first waits for the rotation, for at most 5 seconds. When the panel
// fails, the title gives the reason, and the viewer goes on. The panel closes when the viewer
// closes, and the viewer stays when the user closes the panel. With -snapshot, there is no
// panel.
//
// Before its end, the panel saves a recording, which can take more than a minute, and it
// continues a sandbox that it paused. It does this also after the user closed its window, and
// after Ctrl+C in the terminal of the viewer.
//
// After a crash of the panel, the pause stays. The command "rungvx unpause" ends it.
// The next panel removes the recordings in the guest that are older than one day.
//
// With -android, the viewer sends the files that the user drops on its window to the
// guest, one after the other. It installs a file with the suffix .apk, and it puts each
// other file into the folder Download. When the name of a file exists already, the new
// file gets a number, such as note-2.txt. Each file has the time of its transfer.
//
// A drop has at most 100 files, and the viewer sends no folder. The socket must also allow
// fs.import. Without it, the title gives the reason, and the viewer sends no file.
//
// At the end of a drop, the title shows how many files arrived, and the name and the
// reason of the first failure. A lost connection ends the drop, and its reason replaces the
// first failure. A second drop waits until the first one ends, and then the title shows one
// result for both. The viewer refuses a third drop at that time. The mouse and the keys
// work during a drop.
//
// A paused sandbox starts no install, and it moves no file into the folder Download. The
// title then shows "Waits for Continue", and the viewer tries again each second.
//
// A pause can also come after the start of a request. When a request makes no progress for
// 5 seconds, the viewer reads the state of the sandbox, and again each 5 seconds. A pause
// gives the same text, and the end of the pause removes it. The data of another file than an
// APK file also moves during a pause. While it moves, the title does not show the text.
//
// When the window closes during a drop, the viewer sends no other file and removes the
// temporary file in the guest. It writes one line to standard error, and its exit code
// does not change. The temporary file can stay, for example in a paused sandbox. The first
// drop after one day removes it. Android can still complete an install whose data arrived.
// With -snapshot, the viewer takes no files.
//
// The flag -snapshot FILE writes a PNG file and exits. With -android, the file has
// the direction that the user sees. The viewer asks for it when the delay of
// -snapshot-after ends. The viewer exits with the code 3 when the guest gives no rotation
// within 60 seconds after the screen connection. When the delay is longer than 50 seconds,
// this limit is 10 seconds after the delay. The code is also 3 when no pixels come within
// 60 seconds.
//
// Known limits:
//
//   - A chord uses the US position of a key. On a German layout, Ctrl+Z sends Ctrl+Y.
//   - On macOS, an IME that consumes a key also sends it.
//   - The marked text of an IME is not drawn. A Korean syllable appears when it is complete.
//   - The clipboard exchange is Latin-1.
//   - On macOS, Option text (for example @ on a German layout) is not sent.
//   - On X11, AltGr sends a short Alt press.
//   - At most 1024 runes of one text event are sent. The rest of the event is dropped.
//   - Touch events come only on Windows.
//   - On Linux, the viewer does not see that the window manager made the window full
//     screen. A change between portrait and landscape can then change the size at once,
//     or it can have no effect on the window. On Wayland, the viewer also does not see
//     that the window is minimized, and it changes the size at once.
//   - Android writes a frame of a recording only after a change of the screen. So the
//     video ends at the last change. A recording without a change has one frame and the
//     length 0.
//   - Android ends a recording after 180 seconds, and the panel then saves it.
//   - While the sandbox is slow, the moves of one set of contacts merge into the
//     newest list. When 32 lists wait, each new list takes the place of the
//     newest waiting list, so a short tap can then be lost.
package main
