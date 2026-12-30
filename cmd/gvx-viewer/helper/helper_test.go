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

package helper

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

// guest is Android with the program. Each start of the program runs run.
type guest struct {
	t      *testing.T
	begin  time.Time
	refuse error // the error of each connection
	paths  string
	run    func(start int, req ctrl.ExecRequest) (ctrl.ExecResult, error)

	starts []time.Duration // the times of the connections
	open   int
}

func newGuest(t *testing.T, run func(start int, req ctrl.ExecRequest) (ctrl.ExecResult, error)) *guest {
	return &guest{t: t, begin: time.Now(), run: run, paths: "export BOOTCLASSPATH /a.jar:/b.jar\nexport BAD\nother A B\n\nexport DEX2OATBOOTCLASSPATH /a.jar\n"}
}

func (g *guest) dial(context.Context) (Conn, error) {
	order.Add(1)
	g.starts = append(g.starts, time.Since(g.begin))
	if g.refuse != nil {
		return nil, g.refuse
	}
	g.open++
	return &conn{g}, nil
}

type conn struct{ g *guest }

func (c *conn) Close() error { c.g.open--; return nil }

func (c *conn) Exec(ctx context.Context, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
	if slices.Equal(req.Argv, []string{"/system/bin/cat", "/data/system/environ/classpath"}) {
		if req.User != "" {
			c.g.t.Errorf("the user %q reads the class path, want root", req.User)
		}
		if c.g.paths == "" {
			return ctrl.ExecResult{ExitCode: 1, Stderr: []byte("cat: No such file\n")}, nil
		}
		_, err := io.WriteString(req.Stdout, c.g.paths)
		return ctrl.ExecResult{}, err
	}
	type result struct {
		res ctrl.ExecResult
		err error
	}
	done := make(chan result, 1)
	start := len(c.g.starts) - 1
	go func() {
		res, err := c.g.run(start, req)
		done <- result{res, err}
	}()
	select {
	case r := <-done:
		order.Add(1)
		return r.res, r.err
	case <-ctx.Done():
		order.Add(1)
		return ctrl.ExecResult{}, fmt.Errorf("ctrl: exec.start: %w", ctx.Err())
	}
}

// wait is a program that writes out and then waits for the end of its input.
func wait(out ...string) func(int, ctrl.ExecRequest) (ctrl.ExecResult, error) {
	return func(_ int, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
		for _, part := range out {
			if _, err := io.WriteString(req.Stdout, part); err != nil {
				return ctrl.ExecResult{}, err
			}
		}
		_, err := io.Copy(io.Discard, req.Stdin)
		return ctrl.ExecResult{}, err
	}
}

func text(s string) string { return string(appendMessage(nil, typeText, []byte(s))) }

// log collects the calls of a Config.
type log struct {
	mu    sync.Mutex
	lines []string
}

func (l *log) add(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, line)
}

func (l *log) config(g *guest, sound, clipboard bool) Config {
	cfg := Config{Dial: g.dial, Problem: func(line string) { l.add("problem " + line) }}
	if sound {
		cfg.Sound = func(pcm []byte) { l.add(fmt.Sprintf("sound %q", pcm)) }
	}
	if clipboard {
		cfg.Text = func(text string) { l.add("text " + text) }
	}
	return cfg
}

func (l *log) want(t *testing.T, want ...string) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if !slices.Equal(l.lines, want) {
		t.Errorf("the calls are %q, want %q", l.lines, want)
	}
}

// The program runs as the user shell, gets its own code and its functions as arguments, and
// its messages arrive also in parts.
func TestStart(t *testing.T) {
	for _, tt := range []struct {
		name             string
		sound, clipboard bool
		microphone       bool
		functions        []string
		out              []string
		want             []string
	}{
		{
			name: "both", sound: true, clipboard: true, functions: []string{"sound", "clipboard"},
			out:  []string{"S\x00\x00\x00\x04abcdS\x00\x00", "\x00\x08", "12345678" + text("한글 😀")[:7], text("한글 😀")[7:]},
			want: []string{`sound "abcd"`, `sound "12345678"`, "text 한글 😀"},
		},
		{name: "sound", sound: true, functions: []string{"sound"}, out: []string{"S\x00\x00\x00\x00"}, want: []string{`sound ""`}},
		{
			name: "clipboard", clipboard: true, functions: []string{"clipboard"},
			out:  []string{text("a\xffb") + text("") + "P\x00\x00\x00\x05no\x1b x"},
			want: []string{"text a\uFFFDb", "problem no x"},
		},
		{name: "microphone", microphone: true, functions: []string{"microphone"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var l log
				g := newGuest(t, nil)
				g.run = func(start int, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
					if want := append([]string{"/system/bin/sh", "-c", launch, "sh", base64.StdEncoding.EncodeToString(programs)}, tt.functions...); !slices.Equal(req.Argv, want) {
						t.Errorf("the command is %q, want %q", req.Argv, want)
					}
					if req.User != "2000:2000" {
						t.Errorf("the user is %q", req.User)
					}
					if want := []string{"ANDROID_DATA=/data", "BOOTCLASSPATH=/a.jar:/b.jar", "DEX2OATBOOTCLASSPATH=/a.jar"}; !slices.Equal([]string{req.Env[0], req.Env[len(req.Env)-2], req.Env[len(req.Env)-1]}, want) {
						t.Errorf("the environment is %q, want %q in it", req.Env, want)
					}
					return wait(tt.out...)(start, req)
				}
				cfg := l.config(g, tt.sound, tt.clipboard)
				cfg.Microphone = tt.microphone
				h := Start(cfg)
				synctest.Wait()
				l.want(t, tt.want...)
				h.Close()
				if g.open != 0 || len(g.starts) != 1 {
					t.Errorf("%d connections are open after %d starts, want 0 after 1", g.open, len(g.starts))
				}
			})
		})
	}
}

// A new program gets the last text of either side.
func TestText(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var l log
		var inputs [3]bytes.Buffer
		two, three := strings.Repeat("2", 500_000), strings.Repeat("3", 500_000)
		g := newGuest(t, nil)
		g.run = func(start int, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
			go io.Copy(&inputs[start], req.Stdin)
			if start == 1 {
				io.WriteString(req.Stdout, text(three)+text(three+"b")+text(""))
			}
			time.Sleep(time.Minute)
			return ctrl.ExecResult{ExitCode: 1, Stderr: []byte("restart")}, nil
		}
		h := Start(l.config(g, false, true))
		h.SetText("one")
		time.Sleep(time.Second)
		h.SetText(two)
		h.SetText(two + "a")
		time.Sleep(65 * time.Second) // the second program runs since 62 s
		time.Sleep(time.Minute)      // the third program runs since 124 s
		h.Close()
		synctest.Wait()
		defer time.Sleep(time.Minute) // the end of the last program
		for i, want := range []string{text("one") + text(two), text(two), text(three)} {
			if got := inputs[i].String(); got != want {
				t.Errorf("the program %d got %d bytes that start with %.20q, want %d with %.20q", i, len(got), got, len(want), want)
			}
		}
		l.want(t, "problem the clipboard shares no text above 500 KB",
			"problem the program in Android ended with the exit code 1: restart", "text "+three,
			"problem the clipboard shares no text above 500 KB",
			"problem the program in Android ended with the exit code 1: restart")
	})
}

// The voice never waits for more than 200 ms, because a late voice is worse than a gap.
func TestPlay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		voice := func(first byte, size int) []byte { return append([]byte{first}, make([]byte, size-1)...) }
		var l log
		var got bytes.Buffer
		read := make(chan struct{})
		g := newGuest(t, func(_ int, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
			<-read
			_, err := io.Copy(&got, req.Stdin)
			return ctrl.ExecResult{}, err
		})
		cfg := l.config(g, false, false)
		cfg.Microphone = true
		cfg.Dial = func(ctx context.Context) (Conn, error) {
			time.Sleep(time.Second)
			return g.dial(ctx)
		}
		h := Start(cfg)
		h.Play(voice('0', 2)) // the program does not run yet
		time.Sleep(2 * time.Second)
		synctest.Wait()
		for i := range 4 {
			h.Play(voice('1'+byte(i), MaxVoice/2)) // two parts and their heads are above the limit
		}
		close(read)
		synctest.Wait()
		h.Play(voice('5', MaxVoice+2))
		h.Play(voice('6', MaxVoice))
		synctest.Wait()
		h.Close()
		h.Play(voice('7', 2))
		synctest.Wait()
		var want []byte
		for _, part := range [][]byte{voice('1', MaxVoice/2), voice('2', MaxVoice/2), voice('6', MaxVoice)} {
			want = appendMessage(want, 'V', part)
		}
		if !bytes.Equal(got.Bytes(), want) {
			t.Errorf("the program got %d bytes, want the parts 1, 2, and 6 in %d bytes", got.Len(), len(want))
		}
		l.want(t)
	})
}

// A program with a microphone does not start again, so the voice goes to no new program without a
// press of the user.
func TestMicrophoneEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var l log
		g := newGuest(t, func(int, ctrl.ExecRequest) (ctrl.ExecResult, error) {
			time.Sleep(20 * time.Second)
			return ctrl.ExecResult{ExitCode: 1, Stderr: []byte("no device")}, nil
		})
		cfg := l.config(g, false, false)
		cfg.Microphone = true
		h := Start(cfg)
		time.Sleep(time.Hour)
		h.Close()
		if len(g.starts) != 1 {
			t.Errorf("the program starts %d times, want 1", len(g.starts))
		}
		l.want(t, "problem the program in Android ended with the exit code 1: no device")
	})
}

// Android decides the problems of the program, so they must not fill the terminal of the user.
func TestProblems(t *testing.T) {
	var l log
	h := &Helper{cfg: l.config(nil, true, false)}
	h.report = h.cfg.Problem
	for i := range 3 * maxProblems {
		if err := h.receive(appendMessage(nil, typeProblem, []byte(fmt.Sprint("reason ", i/3)))); err != nil {
			t.Fatal(err)
		}
	}
	want := make([]string, maxProblems)
	for i := range want {
		want[i] = fmt.Sprint("problem reason ", i)
	}
	l.want(t, want...)
	for i := range 3 * maxProblems {
		h.receive(appendMessage(nil, typeProblem, []byte(fmt.Sprint("more ", i))))
	}
	l.want(t, want...)
}

// The wait before the next start doubles up to a minute. After a run of a minute, it is short
// again. The same reason comes one time only.
func TestRetry(t *testing.T) {
	const s = time.Second
	exit := func(after time.Duration, line string) func(int, ctrl.ExecRequest) (ctrl.ExecResult, error) {
		return func(int, ctrl.ExecRequest) (ctrl.ExecResult, error) {
			time.Sleep(after)
			return ctrl.ExecResult{ExitCode: 1, Stderr: []byte(line)}, nil
		}
	}
	for _, tt := range []struct {
		name   string
		change func(*guest)
		starts []time.Duration
		want   []string
	}{
		{
			name:   "no connection",
			change: func(g *guest) { g.refuse = errors.New("connection refused") },
			starts: []time.Duration{0, 2 * s, 6 * s, 14 * s, 30 * s, 62 * s, 122 * s, 182 * s},
			want:   []string{"problem connection refused"},
		},
		{
			name:   "no class path",
			change: func(g *guest) { g.paths = "" },
			starts: []time.Duration{0, 2 * s, 6 * s, 14 * s, 30 * s, 62 * s, 122 * s, 182 * s},
			want:   []string{"problem the class path of Android: cat: No such file"},
		},
		{
			name:   "the program works for a minute",
			change: func(g *guest) { g.run = exit(60*s, "ended") },
			starts: []time.Duration{0, 62 * s, 124 * s, 186 * s},
			want:   []string{"problem the program in Android ended with the exit code 1: ended"},
		},
		{
			name:   "a slow computer",
			change: func(g *guest) { g.run = exit(50*s, "no sound") },
			starts: []time.Duration{0, 52 * s, 106 * s, 164 * s},
			want:   []string{"problem the program in Android ended with the exit code 1: no sound"},
		},
		{
			name: "two reasons",
			change: func(g *guest) {
				g.run = func(start int, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
					return exit(0, "\nreason\x1b "+fmt.Sprint(start/3)+"\nat x")(start, req)
				}
			},
			starts: []time.Duration{0, 2 * s, 6 * s, 14 * s, 30 * s, 62 * s, 122 * s, 182 * s},
			want: []string{
				"problem the program in Android ended with the exit code 1: reason 0",
				"problem the program in Android ended with the exit code 1: reason 1",
				"problem the program in Android ended with the exit code 1: reason 2",
			},
		},
		{
			name: "a wrong message",
			change: func(g *guest) {
				g.run = func(_ int, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
					_, err := io.WriteString(req.Stdout, "S\x00\x00\x00\x03abc")
					return ctrl.ExecResult{}, err
				}
			},
			starts: []time.Duration{0, 2 * s, 6 * s, 14 * s, 30 * s, 62 * s, 122 * s, 182 * s},
			want:   []string{"problem the program in Android sent a wrong message"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var l log
				g := newGuest(t, nil)
				tt.change(g)
				h := Start(l.config(g, true, false))
				time.Sleep(200 * s)
				h.Stop()
				synctest.Wait()
				defer time.Sleep(time.Minute) // the end of the last program
				if !slices.Equal(g.starts, tt.starts) {
					t.Errorf("the starts are at %v, want %v", g.starts, tt.starts)
				}
				l.want(t, tt.want...)
				if g.open != 0 {
					t.Errorf("%d connections are open", g.open)
				}
				h.Close()
			})
		})
	}
}

// Android is not trusted. A wrong message ends the program.
func TestWrongMessages(t *testing.T) {
	for _, out := range []string{
		"X\x00\x00\x00\x00", "S\x00\x00\x00\x02ab", "S\x00\x10\x00\x01", "S\xff\xff\xff\xff", text("a"),
	} {
		var l log
		h := &Helper{cfg: l.config(nil, true, false)}
		r := &splitter{size: messageSize, receive: h.receive}
		var err error
		for i := range len(out) {
			if _, err = r.Write([]byte(out[i : i+1])); err != nil {
				break
			}
		}
		if !errors.Is(err, errMessage) {
			t.Errorf("the message %q gives %v, want an error", out, err)
		}
		l.want(t)
	}
	h := &Helper{cfg: (&log{}).config(nil, false, true)}
	if err := h.receive(appendMessage(nil, typeSound, []byte("abcd"))); !errors.Is(err, errMessage) {
		t.Errorf("sound without a request gives %v, want an error", err)
	}
}

// The shell removes the file of the program before it writes the program, so the file does not stay when the
// viewer ends the shell.
func TestLaunch(t *testing.T) {
	name := "bash"
	if runtime.GOOS == "windows" {
		name = "sh" // the bash of Windows itself starts Linux
	}
	sh, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("the test needs a shell: %v", err)
	}
	dir := t.TempDir()
	for name, text := range map[string]string{
		"base64":      "#!/bin/sh\nls | grep dex >during; cat\n",
		"app_process": "#!/bin/sh\necho \"$CLASSPATH $*\" >arguments; cat <&3 >program\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c := exec.Command(sh, "-c", strings.ReplaceAll(launch, "/data/local/tmp/", "./"), "sh", "the program", "sound", "clipboard")
	c.Dir = dir
	c.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("the shell ends with %v: %s", err, out)
	}
	for name, want := range map[string]string{
		"during": "", "program": "the program\n",
		"arguments": "/proc/self/fd/3 / dev.gfire.gvx.viewer.Helper sound clipboard\n",
	} {
		if text, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(text) != want {
			t.Errorf("the file %s has %q, %v; want %q", name, text, err, want)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.dex")); len(left) != 0 {
		t.Errorf("the files %q stay", left)
	}
}

//go:embed helper.sum
var programSum string

// helper.dex must come from the present source.
func TestProgram(t *testing.T) {
	var source []byte
	files, _ := filepath.Glob("src/dev/gfire/gvx/viewer/*.java") // in their order
	for _, name := range files {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		source = append(source, text...)
	}
	sum := sha256.Sum256(bytes.ReplaceAll(source, []byte("\r\n"), []byte("\n")))
	if got := hex.EncodeToString(sum[:]); got != strings.TrimSpace(programSum) {
		t.Errorf("the source has the SHA-256 value %s, and helper.sum has %s; run scripts/android/build-viewer-helper.sh", got, programSum)
	}
	if !bytes.HasPrefix(programs, []byte("dex\n")) {
		t.Error("helper.dex is not a DEX file")
	}
	// The command must stay in one frame of the control connection.
	if n := base64.StdEncoding.EncodedLen(len(programs)); n > 60<<10 {
		t.Errorf("the program has %d bytes in base64, want at most 60 KiB", n)
	}
}
