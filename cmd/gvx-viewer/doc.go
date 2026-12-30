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
// Mouse and keyboard input use RFB. For Windows multi-touch, pass -control PATH
// to connect to the sandbox's Unix socket. PATH may start with unix:// or unix:.
// The viewer reads PATH.token if present. It exits with status 1 if it can't
// connect or the server doesn't advertise input.touch.
//
// Each touch update sends all active contacts over the control socket. It
// doesn't generate mouse events. Touches that begin outside the picture are
// ignored. Losing focus or closing the window releases all contacts.
//
// The viewer retries BUSY and LIMIT_EXCEEDED for up to 10 seconds before
// dropping an update. Any other error disables touch for the session without
// interrupting mouse or keyboard input.
//
// Hold Ctrl and Alt to zoom. The wheel then scales the picture at the pointer,
// up to 8 times the fitted size, and the left button moves it. The title shows
// the scale. Rotating the screen resets it.
//
// # Android guests
//
// Use -android with -control and a socket that allows exec and input.touch.
// The viewer can start during boot. It retries the screen connection once a
// second for up to 180 seconds and ignores touches until Android is ready.
// If the sandbox is paused at startup, the viewer exits with status 1.
//
// The viewer uses getprop, dumpsys and logcat to follow rotation. Switching
// between portrait and landscape swaps the window dimensions if necessary.
// A maximized, minimized or full-screen window keeps its size until restored.
// After eleven consecutive logcat failures, the picture keeps its last
// orientation. A minute of uninterrupted logging resets the failure count.
//
// The control panel opens once in a browser. It can send keys, rotate the
// display, set a screen profile, change location, battery, thermal and network
// settings, play a route, and capture screenshots, recordings and bug reports.
// Pause requires lifecycle.pause. The browser may open a tab instead of a
// separate window or refuse to move it next to the viewer. Closing the panel
// leaves the viewer running. For a foldable device, the panel shows postures
// instead of screen profiles.
//
// A route is a GPX or KML file. The location follows its places at 1, 2, 5 or
// 10 times the recorded speed, or one place a second if the file has no usable
// times. The last place stays until Clear.
//
// A network profile sets the speed and delay of a mobile network, from LTE to
// GSM. It requires resource.network and the server feature eth0_link. Published
// ports keep their speed, so the screen and adb stay responsive. Airplane mode
// needs only exec. A profile outlives the panel until Reset.
//
// A bug report is the ZIP file that Android writes for developers. It takes
// several minutes and can contain personal data.
//
// The panel saves screenshots and recordings in the gvx subfolder of Pictures.
// On Windows, OneDrive may sync this folder. On Linux the panel also writes
// a temporary start page with a one-use ticket to ~/Pictures/gvx/panel-N.html
// so sandboxed browsers can open it. Don't share this file. The panel removes
// it after the browser connects. Other programs running as the same user and
// extensions with access to the page can operate the controls.
//
// The panel can outlive the viewer while it saves a recording and resumes a
// sandbox it paused. Saving can take over a minute. If the panel crashes during
// a pause, run rungvx unpause. The next panel session removes guest recordings
// older than a day.
//
// # Sound, clipboard and microphone
//
// With -android, the viewer plays the sound of Android. It leaves the sound
// alone with -mute, and it stops with the window.
//
// -clipboard shares text in both directions, including Korean text and emoji.
// Android shows its preview for each text from the computer, and it says that
// Shell pasted from your clipboard after a copy in Android. A text of the
// computer goes to Android when the window has the focus. A text above 500 KB, which
// is about 160,000 Korean characters, isn't shared.
//
// The Microphone button of the panel gives the voice of the user to each app
// that records. The browser asks for permission first, and it can ask again for
// each new panel. A reload of the page turns the microphone off.
//
// Android has no commands for these functions. The viewer starts a small program
// in the guest for them, as the user shell and without an installed app. The
// program takes about 80 MB of guest memory and ends with the viewer. With -mute
// and without -clipboard, it doesn't start. The microphone has its own copy while
// it is on.
//
// # Bluetooth
//
// The image has no Bluetooth radio, only a simulated one with no other device near
// it. -bluetooth PATH joins the Bluetooth of the guest with the one of a second
// Android. The two can then find each other, pair and exchange data. The Bluetooth
// of the computer isn't used.
//
// PATH is the control socket of the second sandbox. It must allow exec and
// net.dial. Give the flag to only one of the two viewers.
//
// The Bluetooth of the guest turns off and on when the join starts and when it
// ends. The Bluetooth of the second Android must be on, and the viewer waits for
// it. After it was off, the viewer turns it off and on one more time, because the
// simulated radio needs a new start.
//
// A pairing stays valid for later joins. A new guest gets the address of an earlier
// one. So after the data of a guest is gone, forget it in the Bluetooth settings of
// the second Android before you pair again.
//
// During the join, a small program takes the place of the Bluetooth service of the
// image. It runs as root and adds about 40 MB of guest memory. The service starts
// again when the viewer ends.
//
// # Saved devices
//
// The device command keeps Android devices for later starts:
//
//	gvx-viewer device create Phone -screen phone
//	gvx-viewer device start Phone
//	gvx-viewer device list
//	gvx-viewer device delete Phone
//
// A device has a name, an image, a screen size, and limits for memory and
// processors. Its data stays in its own volume. With -bluetooth NAME, its Bluetooth
// joins the one of an earlier device while its window is open.
//
// device start runs the sandbox with rungvx and opens the viewer and its panel. The
// first start downloads the image. The screen and adb use free loopback ports.
//
// Closing the window waits for the panel and stops the device. Ctrl+C in the
// terminal does the same. With -keep the device keeps running, and device show
// opens its window again. A stop shuts Android down first. If Android doesn't
// end within 20 seconds, rungvx stop ends the sandbox.
//
// Definitions and the other device files are in gvx/devices in the user's data
// folder, or in GVX_DEVICE_DIR. The viewer looks for rungvx in GVX_RUNGVX, next
// to its own executable, and in PATH.
//
// # File drops
//
// Dropping files requires -android and fs.import. Android installs .apk files.
// Other files appear in Download with the transfer timestamp. A name collision
// adds a number, for example note-2.txt. Drop up to 100 files at once, without
// folders. One more drop can wait while the first runs.
//
// The title shows the transfer count and first failure. A broken connection
// stops the transfer. During a pause, file data can still reach the sandbox,
// but installation and placement wait for Continue. Closing the viewer stops
// further transfers and reports cleanup errors on standard error without
// changing the exit status. A later drop removes temporary files older than a
// day. Android may finish installing a package it already received.
//
// # Snapshots
//
// -snapshot FILE saves a PNG and exits without opening the panel or accepting
// drops. With -android, the viewer queries the rotation after -snapshot-after
// and saves the picture as displayed. Exit status 3 means no pixels arrived
// within 60 seconds or Android didn't report an orientation by the later of
// 60 seconds after connection and 10 seconds after the requested delay.
//
// Known limits:
//
//   - A chord uses the US position of a key. On a German layout, Ctrl+Z sends Ctrl+Y.
//   - On macOS, an IME that consumes a key also sends it.
//   - The marked text of an IME is not drawn. A Korean syllable appears when it is complete.
//   - Without -android, the clipboard exchange is Latin-1.
//   - On macOS, Option text (for example @ on a German layout) is not sent.
//   - On X11, AltGr sends a short Alt press.
//   - At most 1024 runes of one text event are sent. The rest of the event is dropped.
//   - Touch events come only on Windows.
//   - On Linux, the viewer does not see that the window manager made the window full
//     screen. A change between portrait and landscape can then change the size at once,
//     or it can have no effect on the window. On Wayland, the viewer also does not see
//     that the window is minimized, and it changes the size at once.
//   - Android records screen changes rather than elapsed time. A static screen
//     produces a single frame with zero duration. Recording stops after 180
//     seconds and the panel saves the file.
//   - On a slow connection, the viewer coalesces moves for the same contacts.
//     Once the queue fills, a later update can replace a brief tap.
//   - Closing the panel cancels a bug report. Android can still finish its own
//     copy, which then stays in the guest.
//   - The thermal state changes what apps read. It doesn't slow the guest down.
//   - The voice can have a gap of 0.2 seconds when an app starts to record, or when
//     the sound of a viewer starts or ends.
//   - With -bluetooth, the address of the guest depends on the number of guests that
//     joined the second Android before it. With three or more Androids, another order
//     of the starts needs a new pairing.
//   - While the second Android of -bluetooth is paused, its radio doesn't answer.
//     Then Android can restart the Bluetooth of the guest until Continue.
//   - The sound needs an output device on the computer when it starts. After about
//     10 seconds without any device, it ends until the next start of the viewer.
package main
