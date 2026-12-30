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
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/helper"
)

// recorder is an app in Android that records the microphone.
type recorder struct {
	mu   sync.Mutex
	data []byte
}

// Write adds a part of the messages to the program.
func (r *recorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.data = append(r.data, p...)
	return len(p), nil
}

// take returns the voice in the complete messages since the last take.
func (r *recorder) take(t *testing.T) (voice []byte) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.data) >= 5 {
		end := 5 + int(binary.BigEndian.Uint32(r.data[1:]))
		if r.data[0] != 'V' {
			t.Fatalf("the program got a message of the type %q", r.data[0])
		}
		if len(r.data) < end {
			break
		}
		voice = append(voice, r.data[5:end]...)
		r.data = r.data[end:]
	}
	return voice
}

// records adds the program for the microphone to s.
func records(s *fakeServer) *recorder {
	r := new(recorder)
	s.set("/system/bin/sh", func(p *process) (int, string) {
		if want := "microphone"; p.argv[len(p.argv)-1] != want {
			return 1, "the functions are not " + want
		}
		go io.Copy(r, p.stdin)
		return endless(p)
	})
	return r
}

// While the microphone is on, Android gets the voice, and each other action works. A press ends it.
func TestMicrophone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := start(t, newServer())
		app := records(b.s)
		if b.Voice([]byte("ab")) {
			t.Error("the panel takes a voice while the microphone is off")
		}
		see := func(on bool) {
			t.Helper()
			if v := b.View(); v.Microphone != on {
				t.Errorf("the microphone is on: %v, want %v", v.Microphone, on)
			}
		}
		b.Microphone()
		b.wait(voiceLimit - time.Millisecond)
		var want []byte
		for i := range 3 {
			part := []byte{byte(i), 1}
			if !b.Voice(part) {
				t.Error("the panel refuses the voice")
			}
			want = append(want, part...)
			b.wait(voiceLimit - time.Millisecond)
		}
		if got := app.take(t); !bytes.Equal(got, want) {
			t.Errorf("the voice is %q, want %q", got, want)
		}
		see(true)
		b.allOn()
		b.status("", "")

		b.Sandbox()
		b.wait(0)
		b.only(false, "the sandbox is paused", ControlSandbox, ControlMicrophone)
		if !b.Voice([]byte("cd")) {
			t.Error("the panel refuses the voice during a pause")
		}
		b.wait(0)
		if got := app.take(t); len(got) != 0 {
			t.Errorf("the voice %q goes to a sandbox that is paused", got)
		}
		b.Microphone()
		if b.Voice([]byte("cd")) {
			t.Error("the panel takes a voice after the press that ends the microphone")
		}
		b.wait(0)
		b.status("Microphone: done", "Paused")
		see(false)
		b.only(false, "the sandbox is paused", ControlSandbox)
		b.Microphone()
		b.wait(0)
		b.status("Microphone: done", "Paused")
		see(false)
		if b.s.open != 0 || b.Voice([]byte("ef")) {
			t.Errorf("%d connections are open, or the panel takes a voice", b.s.open)
		}
	})
}

// The microphone ends without a voice, for example after a reload of the page, and with an error of
// the program. The panel shows the reason.
func TestMicrophoneEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := start(t, newServer())
		records(b.s)
		b.Microphone()
		b.wait(voiceLimit)
		b.status("Microphone: the page gives no voice", "")

		b.s.set("/system/bin/sh", func(p *process) (int, string) { p.sleep(time.Second); return 1, "no device\n at x" })
		b.Microphone()
		b.wait(time.Second - time.Millisecond)
		b.status("Microphone: the page gives no voice", "")
		b.wait(time.Millisecond)
		b.status("Microphone: the program in Android ended with the exit code 1: no device", "")
		b.allOn()

		b.s.set("/system/bin/sh", func(p *process) (int, string) { p.sleep(11 * time.Second); return 1, "lost" })
		b.Microphone()
		b.wait(0)
		b.s.take()
		for range 11 {
			b.Voice([]byte("ab"))
			b.wait(time.Second)
		}
		b.status("Microphone: the program in Android ended with the exit code 1: lost", "")
		b.wait(time.Hour)
		b.requests() // it does not start again

		records(b.s)
		b.Microphone()
		b.wait(0)
		b.Close()
		b.wait(0)
		if !b.ended() || b.s.open != 0 {
			t.Errorf("the panel ended: %v, and %d connections are open; want true and 0", b.ended(), b.s.open)
		}
		if err := b.Finish(); err != nil {
			t.Errorf("the panel gives the error %v", err)
		}
	})
}

// The user can end the microphone also while the panel gets no new connection.
func TestMicrophoneWithoutConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := start(t, newServer())
		app := records(b.s)
		b.Microphone()
		b.wait(0)
		b.s.mu.Lock()
		b.s.drops = 1 << 20
		b.s.mu.Unlock()
		b.Key(android.Keys[0])
		b.wait(0)
		if v := b.View(); v.Mode != "lost" || !v.Microphone || !b.Voice([]byte("ab")) {
			t.Fatalf("the view is %+v, want no connection and a microphone that is on", v)
		}
		b.wait(0)
		if got := app.take(t); string(got) != "ab" {
			t.Fatalf("Android gets the voice %q, want ab", got)
		}
		b.only(false, b.View().State, ControlMicrophone)
		b.Microphone()
		b.wait(0)
		if v := b.View(); v.Microphone || b.Voice([]byte("cd")) {
			t.Error("the microphone is on after the press")
		}
		b.only(false, b.View().State)
	})
}

// After an error of the microphone, the panel shows the state that the sandbox has now.
func TestMicrophoneReadsState(t *testing.T) {
	for mode, change := range map[string]func(*fakeServer){
		"paused": func(s *fakeServer) { s.setPaused(true) },
		"lost":   func(s *fakeServer) { s.stop() },
	} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := start(t, newServer())
				change(b.s)
				b.Microphone()
				b.wait(time.Second)
				if v := b.View(); v.Mode != mode || v.Microphone {
					t.Errorf("the panel shows the mode %q, and the microphone is on: %v; want %q and false", v.Mode, v.Microphone, mode)
				}
			})
		})
	}
}

// The page gives the voice of the microphone of the user until a press on the button. Without a
// microphone, it says so.
func TestMicrophoneInPage(t *testing.T) {
	s := newServer()
	app := records(s)
	p := showPanel(t, s, testPlace, nil, noStorage, `resizeBy = moveTo = () => {};
		let open = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
		navigator.mediaDevices.getUserMedia = async o => window.stream = await open(o);
		window.AudioContext = class extends AudioContext { constructor(o) { super(o); window.context = this; } };
		let send = fetch, slow = false, empty = false;
		window.fetch = async (path, o) => {
			empty ||= path === '/microphone' && !o.body.size;
			if (path === '/microphone' && slow) {
				slow = false;
				await new Promise(done => setTimeout(done, 500));
			}
			return send(path, o);
		};`, false)
	p.text("h1", "Running")
	p.until("document.body.className", "")
	allow := func(setting string) {
		t.Helper()
		p.call("Browser.setPermission", object{"permission": object{"name": "microphone"}, "setting": setting}, nil)
	}
	const pressed = "document.querySelector('[value=Microphone]').ariaPressed"

	allow("denied")
	p.click("[value=Microphone]")
	p.text(".status", "Microphone: the browser gives no microphone")
	p.until(pressed, "false")

	allow("granted")
	for range 2 {
		p.click("[value=Microphone]")
		p.until(pressed, "true")
		began := time.Now()
		app.take(t)
		var bytes, peak int
		for deadline := began.Add(20 * time.Second); (peak < 1000 || time.Since(began) < 1500*time.Millisecond) && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			voice := app.take(t)
			bytes += len(voice)
			for i := 0; i+1 < len(voice); i += 2 {
				peak = max(peak, int(int16(binary.LittleEndian.Uint16(voice[i:]))))
			}
		}
		// The rate of the voice is 96,000 bytes in a second. A slow computer can drop a part of it.
		if rate := float64(bytes) / time.Since(began).Seconds(); peak < 1000 || rate < 16000 || rate > 120000 {
			t.Errorf("the voice has the peak %d and %.0f bytes in a second", peak, rate)
		}
		// After a slow request, more voice waits than the server takes in one request.
		p.eval("slow = true")
		p.until("String(slow)", "false")
		p.eval("new Promise(done => setTimeout(done, 700))")
		p.eval("stream.getTracks()[0].readyState === 'live' || Promise.reject('the microphone of the user is closed')")
		p.click("[value=Microphone]")
		p.until(pressed, "false")
		p.text(".status", "Microphone: done")
		p.until("stream.getTracks()[0].readyState", "ended")
	}

	// The page closes the microphone of the user also after the end of the device, and when the
	// browser stops the sound of the page.
	for _, end := range []string{"stream.getTracks()[0].stop()", "context.suspend()"} {
		p.click("[value=Microphone]")
		p.until(pressed, "true")
		p.eval(end)
		p.text(".status", "Microphone: the page gives no voice")
		p.until(pressed, "false")
		p.until("stream.getTracks()[0].readyState", "ended")
	}
	p.until("String(empty)", "false") // the page sees the end itself
	p.eval("context.createMediaStreamSource = AudioContext.prototype.createMediaStreamSource = () => { throw new Error('no'); }")
	p.click("[value=Microphone]")
	p.text(".status", "Microphone: the browser gives no microphone")
	p.until("stream.getTracks()[0].readyState", "ended")
	p.until("context.state", "closed")
	if len(p.faults) != 0 {
		t.Errorf("the page has these faults: %q", p.faults)
	}
}

// The server takes at most 200 ms of the voice in one request, and only while the microphone is on. The
// page sees the difference in the code.
func TestVoiceRequest(t *testing.T) {
	if want := fmt.Sprint(helper.MaxVoice / 1920); !strings.Contains(readPage(t, "microphone.js"), "const most = "+want+";") {
		t.Errorf("the page does not send at most %s parts of 20 ms in a request", want)
	}
	if !strings.Contains(readPage(t, "voice.js"), "const size = 960;") {
		t.Error("a part of the voice does not have 20 ms")
	}
	synctest.Test(t, func(t *testing.T) {
		p := newPanel(t, newServer(), nil, nil)
		app := records(p.s)
		page, key := p.open()
		send := func(name string, size, want int) {
			t.Helper()
			res := p.send(t.Context(), http.MethodPost, "/microphone", key, strings.Repeat("a", size))
			res.Body.Close()
			p.wait(0)
			if voice := len(app.take(t)); res.StatusCode != want || want == http.StatusNoContent != (voice == size) {
				t.Errorf("%s: the code is %d, and %d bytes come to Android; want the code %d", name, res.StatusCode, voice, want)
			}
		}
		send("off", 2, http.StatusOK)
		p.press(key, "Microphone", "")
		if !p.last(page).Microphone {
			t.Error("after the press, the microphone is off")
		}
		send("the largest part", helper.MaxVoice, http.StatusNoContent)
		send("too large", helper.MaxVoice+2, http.StatusBadRequest)
		send("half of a sample", 3, http.StatusBadRequest)
		p.press(key, "Microphone", "")
		send("off again", 2, http.StatusOK)
		if got := p.last(page); got.Microphone || got.Status != "Microphone: done" {
			t.Errorf("after the second press, the view is %+v", got)
		}
	})
}
