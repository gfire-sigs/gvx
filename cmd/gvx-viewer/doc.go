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
// Known limits:
//
//   - A chord uses the US position of a key. On a German layout, Ctrl+Z sends Ctrl+Y.
//   - On macOS, an IME that consumes a key also sends it.
//   - The marked text of an IME is not drawn. A Korean syllable appears when it is complete.
//   - The clipboard exchange is Latin-1.
//   - On macOS, Option text (for example @ on a German layout) is not sent.
//   - On X11, AltGr sends a short Alt press.
//   - At most 1024 runes of one text event are sent. The rest of the event is dropped.
package main
