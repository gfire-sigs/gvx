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

package drop

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"testing/iotest"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

// cleaning are the first requests of each drop.
var cleaning = []string{cleanTemp, cleanDownloads}

func TestDrop(t *testing.T) {
	t.Parallel()
	hundred := numbers(maxFiles)
	full := func(p *running) (int, string) { // the text of the server for a full disk
		return 1, fmt.Sprintf("write %q: no space left on device", p.argv[0]+"/"+p.argv[1])
	}
	invalid := func(p *running) (int, string) {
		io.WriteString(p.stdout, "Failure [INSTALL_FAILED_INVALID_APK]\n")
		return 1, ""
	}
	long := func(p *running) (int, string) {
		io.WriteString(p.stdout, strings.Repeat("a", 64<<10+1))
		return 0, ""
	}
	for _, tt := range []struct {
		name     string
		dropped  fs.FS
		programs map[string]program
		title    string
		calls    []string // without the first two
		files    map[string]string
	}{
		{
			"an APK file and two files with one name", texts("App.APK", "a/note.txt", "b/note.txt"), nil,
			"3 of 3 files arrived",
			[]string{"install 7", "import", "place note.txt", "import", "place note.txt"},
			map[string]string{"app": "App.APK", "note.txt": "a/note.txt", "note-2.txt": "b/note.txt"},
		},
		{
			"an empty file", texts().with("a", &fstest.MapFile{}), nil, "1 of 1 files arrived",
			[]string{"import", "place a"},
			map[string]string{"a": ""},
		},
		{
			"a failed import", texts("a", "b", "c"),
			map[string]program{importFile: second(full)},
			"2 of 3 files arrived: b: write \"/data/local/tmp/gvx-import-HEX\": no space left on device",
			[]string{"import", "place a", "import", "remove", "import", "place c"},
			map[string]string{"a": "a", "c": "c"},
		},
		{
			"a failed script", texts("a", "b", "c"),
			map[string]program{placeFile: second(fails("no\x1b space\u202e\nleft\u200b"))},
			"2 of 3 files arrived: b: no space left",
			[]string{"import", "place a", "import", "place b", "remove", "import", "place c"},
			map[string]string{"a": "a", "c": "c"},
		},
		{
			"a failed install", texts("a.apk", "b.apk"),
			map[string]program{installFile: second(invalid)},
			"1 of 2 files arrived: b.apk: Failure [INSTALL_FAILED_INVALID_APK]",
			[]string{"install 5", "install 5"},
			map[string]string{"app": "a.apk"},
		},
		{
			"a long output of the installer", texts("a.apk"),
			map[string]program{installFile: long},
			"0 of 1 files arrived: a.apk: the answer is above the size limit",
			[]string{"install 5"},
			nil,
		},
		{
			"a long output of the script", texts("a"),
			map[string]program{placeFile: long},
			"0 of 1 files arrived: a: the answer is above the size limit",
			[]string{"import", "place a", "remove"},
			nil,
		},
		{
			"two failures", texts("a", "b"),
			map[string]program{placeFile: fails("no storage")},
			"0 of 2 files arrived: a: no storage",
			[]string{"import", "place a", "remove", "import", "place b", "remove"},
			nil,
		},
		{
			"a failed cleanup", texts("a.apk"),
			map[string]program{cleanDownloads: fails("No such file or directory")},
			"1 of 1 files arrived",
			[]string{"install 5"},
			map[string]string{"app": "a.apk"},
		},
		{
			"a folder and a file", texts("a").with("sub", folder), nil,
			"1 of 2 files arrived: sub: a drop sends only files",
			[]string{"import", "place a"},
			map[string]string{"a": "a"},
		},
		{
			"a lost file and two files after it",
			lostFiles{},
			nil,
			"1 of 4 files arrived: b.txt: file does not exist",
			[]string{"import", "place a.txt"},
			map[string]string{"a.txt": "a.txt"},
		},
		{
			"a short file",
			changedFiles{texts("a", "b", "c.apk"), "b", ""},
			nil,
			"2 of 3 files arrived: b: the file changed during the transfer",
			[]string{"import", "place a", "import", "end import", "remove", "install 5"},
			map[string]string{"a": "a", "app": "c.apk"},
		},
		{
			"a long APK file",
			changedFiles{texts("a.apk", "b"), "a.apk", "123456"},
			nil,
			"1 of 2 files arrived: a.apk: the file changed during the transfer",
			[]string{"install 5", "end install", "import", "place b"},
			map[string]string{"b": "b"},
		},
		{
			"100 files and a folder", texts(hundred...).with("sub", folder), nil,
			"100 of 101 files arrived: sub: a drop sends only files", importsOf(hundred), contents(hundred),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				g := newGuest(t)
				maps.Copy(g.programs, tt.programs)
				b := start(g)
				b.Drop(tt.dropped)
				b.Wait()
				b.title(tt.title)
				b.calls(slices.Concat(cleaning, tt.calls)...)
				b.files(tt.files)
			})
		})
	}
}

// numbers returns n file names.
func numbers(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("%03d.txt", i)
	}
	return names
}

// second returns a program that is f at its second run. Each other run is the program of
// the guest.
func second(f program) program {
	runs := 0
	return func(p *running) (int, string) {
		if runs++; runs == 2 {
			return f(p)
		}
		return p.usual(p)
	}
}

// importsOf returns the requests for files.
func importsOf(files []string) []string {
	var calls []string
	for _, f := range files {
		calls = append(calls, importFile, placeFile+" "+f)
	}
	return calls
}

// contents returns the files of the guest after a drop of texts(files...).
func contents(files []string) map[string]string {
	m := map[string]string{}
	for _, f := range files {
		m[f] = f
	}
	return m
}

// changedFiles are entries with one file that gets the content text after its size is known.
type changedFiles struct {
	entries
	name, text string
}

func (c changedFiles) Open(name string) (fs.File, error) {
	f, err := c.entries.Open(name)
	if err == nil && name == c.name {
		return changedFile{f.(entry), strings.NewReader(c.text)}, nil
	}
	return f, err
}

type changedFile struct {
	entry
	text io.Reader
}

func (f changedFile) Read(p []byte) (int, error) { return f.text.Read(p) }

func TestDropRejectsFilesThatBecomeNonregular(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		mode fs.FileMode
	}{
		{"a.apk", fs.ModeDir},
		{"a.txt", fs.ModeNamedPipe},
		{"a.txt", fs.ModeSymlink},
	} {
		t.Run(tt.mode.String(), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := start(newGuest(t))
				b.Drop(&swappedFile{entries: texts(tt.name, "b.txt"), name: tt.name, mode: tt.mode})
				b.Wait()
				b.title("1 of 2 files arrived: " + tt.name + ": a drop sends only files")
				b.files(map[string]string{"b.txt": "b.txt"})
				b.calls(slices.Concat(cleaning, importsOf([]string{"b.txt"}))...)
			})
		})
	}
}

type swappedFile struct {
	entries
	name   string
	mode   fs.FileMode
	opened bool
}

func (f *swappedFile) Open(name string) (fs.File, error) {
	if name == f.name {
		if f.opened {
			return texts().with(name, &fstest.MapFile{Mode: f.mode}).Open(name)
		}
		f.opened = true
	}
	return f.entries.Open(name)
}

func TestDropWithoutRequest(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		dropped entries
		title   string
	}{
		{"101 files", texts(numbers(maxFiles + 1)...), "A drop has at most 100 files"},
		{"a folder", texts().with("sub", folder), "0 of 1 files arrived: sub: a drop sends only files"},
		{"two names", texts("a\u202e\n", `b\b`), "0 of 2 files arrived: a: " + errName.Error()},
		{"nothing", entries{}, "0 of 0 files arrived"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := start(newGuest(t))
				b.Drop(tt.dropped)
				b.Wait()
				b.title(tt.title)
				b.calls()
			})
		})
	}
}

func TestDropCleanup(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		paused bool
		clean  program
		first  time.Duration // the time of the first import
	}{
		{"a paused sandbox", true, nil, 0},
		{"no answer", false, endless, time.Minute},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				g := newGuest(t)
				g.paused = tt.paused
				g.programs[cleanTemp], g.programs[cleanDownloads] = tt.clean, tt.clean
				b := start(g)
				b.Drop(texts("a"))
				b.pass(tt.first + time.Millisecond)
				b.at(importFile, tt.first)
				g.setPaused(false)
				b.Wait()
				b.title("1 of 1 files arrived")
			})
		})
	}
}

// The removal after an error has a limit of 30 seconds.
func TestDropRemovalLimit(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := newGuest(t)
		g.programs[placeFile], g.programs[removeFile] = fails("no storage"), endless
		b := start(g)
		b.Drop(texts("a"))
		begin := time.Now()
		b.Wait()
		if d := time.Since(begin); d != 30*time.Second {
			t.Errorf("the drop ended after %v, want 30s", d)
		}
		b.title("0 of 1 files arrived: a: no storage")
	})
}

func TestDropPause(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, file string
		calls      []string // the requests that need the guest to run come three times
	}{
		{"an install", "a.apk", []string{"install 5", "install 5", "install 5"}},
		{"another file", "a", []string{importFile, "place a", "place a", "place a"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				g := newGuest(t)
				g.setPaused(true)
				long := func(p *running) (int, string) {
					code, stderr := p.usual(p)
					p.sleep(62 * time.Second)
					return code, stderr
				}
				g.programs[installFile], g.programs[placeFile] = long, long
				b := start(g)
				b.Drop(texts(tt.file))
				b.pass(time.Millisecond)
				b.title("Waits for Continue")
				b.pass(time.Second)
				g.setPaused(false)
				b.title("Waits for Continue")
				b.pass(time.Second)
				b.title("") // the command runs
				b.Wait()
				b.title("1 of 1 files arrived")
				b.calls(slices.Concat(cleaning, tt.calls, reads(12))...)
			})
		})
	}
}

// The message about a third drop does not hide the pause.
func TestDropPauseThirdDrop(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := newGuest(t)
		g.setPaused(true)
		g.programs[installFile] = func(p *running) (int, string) {
			code, stderr := p.usual(p)
			p.sleep(3 * time.Second)
			return code, stderr
		}
		b := start(g)
		b.Drop(texts("a.apk"))
		b.pass(time.Millisecond)
		b.title("Waits for Continue")
		b.Drop(texts("b"))
		b.Drop(texts("c"))
		b.title("One drop waits already")
		b.pass(2 * time.Second)
		b.title("Waits for Continue")
		g.setPaused(false)
		b.pass(time.Second)
		b.title("") // the install runs
		b.Wait()
		b.title("2 of 2 files arrived")
	})
}

// The title follows the state of the sandbox while a request makes no progress.
func TestDropPauseDuringRequest(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, file string
		last       string   // the request that takes 92 seconds after its input
		calls      []string // the requests until then
		after      []string
	}{
		{"an install", "a.apk", installFile, []string{"install 5"}, nil},
		{"an import", "a", importFile, []string{importFile}, []string{"place a"}},
		{"a script", "a", placeFile, []string{importFile, "place a"}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				g := newGuest(t)
				g.programs[tt.last] = func(p *running) (int, string) {
					code, stderr := p.usual(p)
					p.sleep(92 * time.Second)
					return code, stderr
				}
				b := start(g)
				b.Drop(texts(tt.file))
				b.pass(21 * time.Second)
				b.title("")
				g.setPaused(true)
				b.pass(6 * time.Second)
				b.title("Waits for Continue")
				b.pass(30 * time.Second)
				b.title("Waits for Continue")
				g.setPaused(false)
				b.pass(6 * time.Second)
				b.title("")
				b.Wait()
				b.title("1 of 1 files arrived")
				b.calls(slices.Concat(cleaning, tt.calls, reads(18), tt.after)...)
			})
		})
	}
}

// An import that moves its data needs no question about the state.
func TestDropPauseDuringData(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := newGuest(t)
		g.programs[importFile] = func(p *running) (int, string) {
			p.stdin = &slowReader{iotest.OneByteReader(p.stdin), p, 4 * time.Second}
			return p.usual(p)
		}
		g.setPaused(true)
		b := start(g)
		b.Drop(texts("a long name"))
		b.pass(30 * time.Second)
		b.title("")
		b.calls(cleanTemp, cleanDownloads, importFile)
		g.setPaused(false)
		b.Wait()
		b.title("1 of 1 files arrived")
		b.calls("place a long name")
	})
}

// reads returns n requests for the state.
func reads(n int) []string { return slices.Repeat([]string{readState}, n) }

func TestDropLimit(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, file string
		last       string // the request that gets no answer
		calls      []string
	}{
		{"an install", "a.apk", installFile, []string{"install 5"}},
		{"an import", "a", importFile, []string{importFile}},
		{"a script", "a", placeFile, []string{importFile, "place a"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				g := newGuest(t)
				g.programs[tt.last] = endless
				b := start(g)
				b.Drop(texts(tt.file))
				begin := time.Now()
				b.pass(4 * time.Minute)
				g.setPaused(true)
				b.pass(2 * time.Minute) // the pause is active at the end of the limit
				b.title("Waits for Continue")
				g.setPaused(false)
				b.Wait()
				if d := time.Since(begin); d != 10*time.Minute {
					t.Errorf("the drop ended after %v, want 10m", d)
				}
				b.title("0 of 1 files arrived: " + tt.file + ": no answer in 300 s")
				calls := slices.Concat(cleaning, tt.calls, reads(120), []string{"end " + tt.last})
				if tt.last != installFile {
					calls = append(calls, removeFile)
				}
				b.calls(calls...)
			})
		})
	}
	t.Run("a pause inside the limit", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			g := newGuest(t)
			g.programs[placeFile] = endless
			b := start(g)
			b.Drop(texts("a"))
			begin := time.Now()
			b.pass(time.Minute)
			g.setPaused(true)
			b.pass(3 * time.Minute)
			g.setPaused(false)
			b.Wait()
			if d := time.Since(begin); d != 5*time.Minute {
				t.Errorf("the drop ended after %v, want 5m", d)
			}
			b.title("0 of 1 files arrived: a: no answer in 300 s")
		})
	})
	t.Run("progress", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			g := newGuest(t)
			slow := func(p *running) (int, string) {
				p.sleep(4 * time.Minute)
				p.stdin = &slowReader{p.stdin, p, 4 * time.Minute}
				return p.usual(p)
			}
			g.programs[importFile], g.programs[installFile] = slow, slow
			b := start(g)
			b.Drop(texts("a.apk", "b"))
			b.Wait()
			b.title("2 of 2 files arrived")
		})
	})
}

// zeros is a dropped file with size zero bytes.
type zeros struct{ size int64 }

func (z zeros) Open(name string) (fs.File, error) {
	info := entries{"a": {Mode: 0o600}}
	f, err := info.Open(name)
	if err != nil || name == "." {
		return f, err
	}
	return zeroFile{entry{f}, z.size, io.LimitReader(zeroReader{}, z.size)}, nil
}

// zeroFile is the open file of zeros.
type zeroFile struct {
	entry
	size int64
	data io.Reader
}

func (f zeroFile) Read(p []byte) (int, error) { return f.data.Read(p) }

func (f zeroFile) Stat() (fs.FileInfo, error) {
	info, err := f.entry.Stat()
	return zeroInfo{info, f.size}, err
}

type zeroInfo struct {
	fs.FileInfo
	size int64
}

func (i zeroInfo) Size() int64 { return i.size }

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// The script copies the data of a file to another file system and gives no sign of its
// progress. So a large file has more time.
func TestDropLimitOfLargeFile(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		size int64
		copy time.Duration
		want string
	}{
		{"a slow copy", 256 << 20, 6 * time.Minute, "1 of 1 files arrived"},
		{"a copy without an end", 256 << 20, time.Hour, "0 of 1 files arrived: a: no answer in 364 s"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				g := newGuest(t)
				g.programs[importFile] = func(p *running) (int, string) {
					if n, err := io.Copy(io.Discard, p.stdin); n != tt.size || err != nil {
						t.Errorf("the import has %d bytes and the error %v", n, err)
					}
					return 0, ""
				}
				g.programs[placeFile] = func(p *running) (int, string) {
					p.sleep(tt.copy)
					return 0, ""
				}
				b := start(g)
				b.Drop(zeros{tt.size})
				b.Wait()
				b.title(tt.want)
			})
		})
	}
}

// An answer about the state can come after the end of its request. It changes no message.
func TestLateAnswer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := start(newGuest(t))
		request, end := context.WithCancel(t.Context())
		b.wait(request, true)
		b.title("Waits for Continue")
		b.Drop(texts("a"))
		b.Wait()
		end()
		b.wait(request, true)
		b.title("1 of 1 files arrived")
	})
}

// slowReader waits for the time wait after each read.
type slowReader struct {
	io.Reader
	p    *running
	wait time.Duration
}

func (r *slowReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.p.sleep(r.wait)
	return n, err
}

func TestDropLostConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := newGuest(t)
		g.programs[placeFile] = fails("no storage")
		g.programs[installFile] = endless
		b := start(g)
		b.Drop(texts("a", "b.apk", "c"))
		b.pass(time.Second)
		g.stop()
		b.Wait()
		b.title("0 of 3 files arrived: b.apk: ctrl: read the reply: EOF")
		b.calls(cleanTemp, cleanDownloads, importFile, "place a", removeFile, "install 5")
	})
}

// A lost connection replaces the first failure, also the one of an earlier drop.
func TestDropQueueLostConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := newGuest(t)
		g.programs[importFile] = endless
		b := start(g)
		gate := make(chan struct{})
		b.Drop(gated{texts().with("sub", folder), gate})
		b.Drop(texts("a", "b", "c"))
		close(gate)
		b.pass(time.Second)
		g.stop()
		b.Wait()
		b.title("0 of 4 files arrived: a: ctrl: read the reply: EOF")
	})
}

func TestDropNotAllowed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := newGuest(t)
		g.refused = ctrl.CapImport
		b := start(g)
		b.Drop(texts("a", "b"))
		b.Wait()
		b.title("0 of 2 files arrived: a: " + ctrl.ErrNotAllowed.Error() + " fs.import")
		b.calls()
	})
}

func TestDropQueue(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := newGuest(t)
		g.programs[importFile] = func(p *running) (int, string) {
			p.sleep(62 * time.Second)
			return p.usual(p)
		}
		b := start(g)
		b.Drop(texts("a"))
		b.Drop(texts("b").with("sub", folder))
		b.title("")
		b.Drop(texts("c"))
		b.title("One drop waits already")
		_, first := b.Message()
		b.Drop(texts("c"))
		if _, second := b.Message(); second == first {
			t.Error("the same message again has the same number")
		}
		b.pass(62 * time.Second)
		b.title("") // the second drop runs
		b.Drop(texts("d"))
		b.Wait()
		b.title("3 of 4 files arrived: sub: a drop sends only files")
		b.Drop(texts("e"))
		b.title("")
		b.Wait()
		b.title("1 of 1 files arrived")
		b.files(map[string]string{"a": "a", "b": "b", "d": "d", "e": "e"})
		var calls []string
		for _, f := range []string{"a", "b", "d", "e"} {
			calls = slices.Concat(calls, cleaning, []string{importFile}, reads(12), []string{"place " + f})
		}
		b.calls(calls...)
	})
}

func TestWaitFinishesBeforeANewBatch(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := newGuest(t)
		first, next := make(chan struct{}), make(chan struct{})
		var s *Sender
		s = New(g.dial, func() {
			if msg, _ := s.Message(); msg == "1 of 1 files arrived" {
				s.Drop(gated{texts("b", "c"), next})
			}
		})
		defer s.Close()

		s.Drop(gated{texts("a"), first})
		waited := make(chan struct{})
		go func() {
			s.Wait()
			close(waited)
		}()
		synctest.Wait()
		select {
		case <-waited:
			t.Error("Wait returned while the first batch was still blocked")
		default:
		}
		close(first)
		synctest.Wait()
		select {
		case <-waited:
		default:
			t.Error("Wait remained blocked on the next batch")
		}
		close(next)
		s.Wait()
		if msg, _ := s.Message(); msg != "2 of 2 files arrived" {
			t.Errorf("the next batch reported %q", msg)
		}
	})
}

// gated is a file system that opens nothing before the end of closed.
type gated struct {
	fs.FS
	closed <-chan struct{}
}

func (g gated) Open(name string) (fs.File, error) {
	<-g.closed
	return g.FS.Open(name)
}

// Two drops directly after each other give one result.
func TestDropQueueResult(t *testing.T) {
	t.Parallel()
	many := texts(numbers(maxFiles + 1)...)
	for _, tt := range []struct {
		name          string
		first, second entries
		title         string
	}{
		{"two files", texts("a"), texts("b"), "2 of 2 files arrived"},
		{"a failure of the first drop", texts().with("sub", folder), texts("a", `b\b`), "1 of 3 files arrived: sub: a drop sends only files"},
		{"a failure of the second drop", texts("a"), texts("b", "c\n"), "2 of 3 files arrived: c: " + errName.Error()},
		{"a refused second drop", texts("a"), many, "1 of 1 files arrived: A drop has at most 100 files"},
		{"a refused first drop", many, texts("a"), "1 of 1 files arrived: A drop has at most 100 files"},
		{"a failure before a refused drop", texts("a\n"), many, "0 of 1 files arrived: a: " + errName.Error()},
		{"two refused drops", many, many, "A drop has at most 100 files"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := start(newGuest(t))
				gate := make(chan struct{})
				b.Drop(gated{tt.first, gate})
				b.Drop(tt.second)
				close(gate)
				b.Wait()
				b.title(tt.title)
			})
		})
	}
}

func TestStop(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		file   string
		paused bool
		last   string // the request without an answer
		calls  []string
	}{
		{"an import", "b", false, importFile, []string{importFile, "end import", removeFile}},
		{"a script", "b", false, placeFile, []string{importFile, "place b", "end place", removeFile}},
		{"an install", "b.apk", false, installFile, []string{"install 5", "end install"}},
		{"a cleanup", "b", false, cleanTemp, []string{"end " + cleanTemp}},
		{"a wait for the end of a pause", "b", true, placeFile, []string{importFile, "place b", "place b", removeFile}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				g := newGuest(t)
				g.setPaused(tt.paused)
				g.programs[tt.last] = endless
				b := start(g)
				b.Drop(texts(tt.file, "c"))
				b.Drop(texts("d"))
				b.pass(time.Second)
				b.Stop()
				b.pass(0)
				begin := time.Now()
				want := "0 of 2 files arrived, then the window closed"
				if tt.paused {
					want += "; could not remove the temporary file: the sandbox is paused"
				}
				if line := b.Close(); line != want {
					t.Errorf("Close returned %q, want %q", line, want)
				}
				if d := time.Since(begin); d != 0 {
					t.Errorf("the close took %v", d)
				}
				b.Drop(texts("e"))
				b.pass(time.Hour)
				calls := cleaning
				if tt.last == cleanTemp {
					calls = calls[:1]
				}
				b.calls(slices.Concat(calls, tt.calls)...)
			})
		})
	}
}

func TestStopWithoutDrop(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := start(newGuest(t))
		b.Drop(texts("a"))
		b.Wait()
		b.Stop()
		if line := b.Close(); line != "" {
			t.Errorf("the line is %q", line)
		}
	})
}

func TestStopBeforeFirstFile(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := start(newGuest(t))
		gate := make(chan struct{})
		b.Drop(gated{texts("a"), gate})
		b.pass(time.Second)
		if line := b.Close(); line != "the window closed before the first file" {
			t.Errorf("the line is %q", line)
		}
		close(gate)
		b.Wait()
		b.calls()
	})
}

func TestCloseReportsFailedCleanupOfInterruptedImport(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := newGuest(t)
		g.programs[importFile] = copiedBeforeCancel
		g.programs[removeFile] = fails("read-only filesystem")
		b := start(g)
		b.Drop(texts("note.txt"))
		synctest.Wait()

		want := "0 of 1 files arrived, then the window closed; could not remove the temporary file: read-only filesystem"
		if got := b.Close(); got != want {
			t.Errorf("Close returned %q, want %q", got, want)
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		if got := g.files[g.temp]; got != "note.txt" {
			t.Errorf("the interrupted import left %q, want note.txt", got)
		}
	})
}

func TestCloseDoesNotWaitPastDeadlineForCleanup(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		allow := make(chan struct{})
		defer close(allow)
		g := newGuest(t)
		g.programs[importFile] = copiedBeforeCancel
		g.programs[removeFile] = func(p *running) (int, string) {
			<-allow
			return p.usual(p)
		}
		b := start(g)
		b.Drop(texts("note.txt"))
		synctest.Wait()

		begin := time.Now()
		want := "0 of 1 files arrived, then the window closed; timed out waiting to remove the temporary file"
		if got := b.Close(); got != want {
			t.Errorf("Close returned %q, want %q", got, want)
		}
		if elapsed := time.Since(begin); elapsed != closeLimit {
			t.Errorf("Close took %v, want %v", elapsed, closeLimit)
		}
	})
}

func copiedBeforeCancel(p *running) (int, string) {
	code, stderr := p.usual(p)
	<-p.killed
	return code, stderr
}

// A close has a limit, also when the guest or the server gives no answer.
func TestStopLimit(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		hang func(g *fakeGuest)
	}{
		{"the removal", func(g *fakeGuest) { g.programs[importFile], g.programs[removeFile] = endless, stuck }},
		{"a dial", func(g *fakeGuest) { g.hangs = make(chan struct{}) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				g := newGuest(t)
				tt.hang(g)
				b := start(g)
				b.Drop(texts("a", "b"))
				b.pass(time.Second)
				begin := time.Now()
				b.Stop()
				b.pass(time.Second)
				want := "0 of 2 files arrived, then the window closed"
				if g.hangs == nil {
					want += "; could not remove the temporary file: no answer in 2 s"
				}
				if line := b.Close(); line != want {
					t.Errorf("Close returned %q, want %q", line, want)
				}
				if d := time.Since(begin); d <= time.Second || d > 4500*time.Millisecond {
					t.Errorf("the close ended %v after the stop, want at most 4.5s", d)
				}
				if g.hangs == nil {
					return
				}
				close(g.hangs)
				b.pass(time.Hour)
				b.calls() // nothing starts after the end
			})
		})
	}
}

// stuck is a program that ends 2 seconds after its request.
func stuck(p *running) (int, string) {
	<-p.killed
	time.Sleep(2 * time.Second)
	return 137, ""
}
