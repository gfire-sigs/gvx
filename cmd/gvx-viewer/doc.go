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
// cannot connect, or when the socket does not allow input.touch. The viewer sends
// no other request on the socket. With the flag, the window asks ggwd for touch
// events, and a touch makes no mouse event. Each change of the touches sends the
// full list of contacts to the touch screen of the sandbox, through the request
// input.touch on the socket. A touch never goes over RFB. The mouse and the keys
// still go over RFB. A touch that starts on the black border around the frame has
// no effect. When the window loses the focus or closes, the viewer lifts every
// touch. Without the flag, the viewer asks for no touch events.
//
// The viewer sends a list again while the sandbox replies BUSY or LIMIT_EXCEEDED,
// for at most 10 seconds, and then drops that list. After any other error, the
// touch input stops: the viewer logs one line, and touches then have no effect
// for the rest of the session. The mouse and the keys still work.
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
//   - While the sandbox is slow, the moves of one set of contacts merge into the
//     newest list. When 32 lists wait, each new list takes the place of the
//     newest waiting list, so a short tap can then be lost.
package main
