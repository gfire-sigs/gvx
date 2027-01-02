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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const (
	guestReport = "/data/user_de/0/com.android.shell/files/bugreports/bugreport-a-2026-12-28.zip"
	reportCall  = "bugreportz -p"
	readCall    = "cat " + guestReport
	deleteCall  = `sh -c rm "$1" && rm -f "${1%.zip}"-dumpstate_log-*.txt sh ` + guestReport
	zip         = "PK\x03\x04files"
)

// writesReport returns bugreportz. It prints one line after each time in steps, and then last.
func writesReport(last string, steps ...time.Duration) fakeCommand {
	return func(p *process) (int, string) {
		p.write("BEGIN:" + guestReport + "\n")
		for _, d := range steps {
			if !p.sleep(d) {
				return 137, ""
			}
			p.write("PROGRESS:12/5000\n")
		}
		p.write(last)
		return 0, ""
	}
}

// A bug report takes minutes. The view shows its start, and only its own control is off.
func TestReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["bugreportz"] = writesReport("OK:"+guestReport+"\n", 2*time.Minute, 2*time.Minute, 2*time.Minute)
		b := start(t, s)
		b.Report()
		began := time.Now()
		b.wait(6*time.Minute - time.Millisecond)
		b.Report() // it has no effect
		b.wait(0)
		b.requests(reportCall)
		b.only(true, "a bug report runs", ControlReport)
		if got := b.View().Report; !got.Equal(began) {
			t.Errorf("the start of the bug report is %v, want %v", got, began)
		}
		file := "bugreport-" + began.Format("20060102-150405") + ".zip"
		b.wait(time.Millisecond)
		b.requests(readCall, deleteCall)
		b.status("Bug report: "+filepath.Join(b.dir, file), "")
		b.files(map[string]string{file: zip})
		b.allOn()
		if v := b.View(); !v.Report.IsZero() || v.File != filepath.Join(b.dir, file) {
			t.Errorf("after the bug report, its start is %v and the file is %q", v.Report, v.File)
		}
	})
}

// A bug report that fails leaves no file on this computer, except when only the file in the guest
// stays.
func TestReportFails(t *testing.T) {
	good := writesReport("OK:" + guestReport + "\n")
	for _, tt := range []struct {
		name        string
		report, cat fakeCommand
		error       string
		requests    []string
	}{
		{"the guest gives a reason", writesReport("FAIL:no space\x1b\n"), nil, "no space", []string{reportCall}},
		{"no file", writesReport("OK\n"), nil, "the guest gave no bug report", []string{reportCall}},
		{"an exit code", fails("no service\n"), nil, "no service", []string{reportCall}},
		{"no new line", writesReport("", reportLimit+time.Second), nil, "no answer in 180 s", []string{reportCall}},
		{"another file", good, func(p *process) (int, string) { p.write("text"); return 0, "" }, "the answer of the guest is not a ZIP file", []string{reportCall, readCall, deleteCall}},
		{"a short file", good, func(p *process) (int, string) { p.write("PK"); return 0, "" }, "the answer of the guest is not a ZIP file", []string{reportCall, readCall, deleteCall}},
		{"no permission", good, fails("cat: denied\n"), "cat: denied", []string{reportCall, readCall, deleteCall}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServer()
				s.commands["bugreportz"], s.commands["cat"] = tt.report, tt.cat
				b := start(t, s)
				b.Report()
				b.wait(reportLimit)
				b.requests(tt.requests...)
				b.status("Bug report: "+tt.error, "")
				b.files(nil)
				b.allOn()
			})
		})
	}
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.set("sh", fails("rm: denied\n"))
		b := start(t, s)
		b.Report()
		file := name("bugreport-", ".zip")
		b.wait(0)
		b.status("Bug report: "+filepath.Join(b.dir, file)+": the file in the guest stays: rm: denied", "")
		b.files(map[string]string{file: zip})

		s.set("cat", fails("cat: denied\n"))
		b.Report()
		b.wait(0)
		b.status("Bug report: cat: denied: the file in the guest stays: rm: denied", "")
		b.files(map[string]string{file: zip})
	})
}

// A copy that stops also ends its connection. The report still goes from the guest, because it has
// personal data.
func TestReportCopyStalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["bugreportz"] = writesReport("OK:" + guestReport + "\n")
		s.commands["cat"] = func(p *process) (int, string) { p.write(zip); return endless(p) }
		b := start(t, s)
		b.Report()
		b.wait(copyLimit)
		b.requests(reportCall, readCall, deleteCall)
		b.status("Bug report: no answer in 60 s", "")
		b.files(nil)
		b.allOn()
	})
}

// A bug report takes minutes, so a folder that does not work gives its error before them.
func TestReportWithoutFolder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := start(t, newServer())
		b.Runner.dir = filepath.Join(b.dir, "file")
		if err := os.WriteFile(b.Runner.dir, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		b.Report()
		b.wait(0)
		b.requests()
		if v := b.View(); !strings.HasPrefix(v.Status, "Bug report: mkdir ") {
			t.Errorf("the status is %q", v.Status)
		}
		b.allOn()
	})
}

// A pause and a slow copy do not end a bug report.
func TestSlowReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["bugreportz"] = writesReport("OK:"+guestReport+"\n", reportLimit+time.Minute)
		s.commands["cat"] = func(p *process) (int, string) {
			p.write(zip)
			for _, d := range []time.Duration{copyLimit - 1, copyLimit - 1, copyLimit + 30*time.Second} {
				if !p.sleep(d) {
					return 137, ""
				}
				p.write("-")
			}
			return 0, ""
		}
		b := start(t, s)
		pause := func(after time.Duration) {
			b.wait(after)
			s.setPaused(true)
			b.wait(20 * time.Second)
			s.setPaused(false)
		}
		file := name("bugreport-", ".zip")
		b.Report()
		pause(reportLimit - 10*time.Second)
		b.wait(50*time.Second + 2*copyLimit)
		pause(copyLimit - 10*time.Second)
		b.wait(time.Minute)
		b.status("Bug report: "+filepath.Join(b.dir, file), "")
		b.files(map[string]string{file: zip + "---"})
	})
}

// A close of the panel ends a bug report at once, also during the copy. After the start of the copy, the file
// goes from the guest, and an error of this removal is an error of the panel.
func TestCloseDuringReport(t *testing.T) {
	for _, tt := range []struct {
		name     string
		wait     time.Duration
		remove   fakeCommand
		requests []string
		error    string
	}{
		{"in the guest", time.Second, nil, []string{reportCall}, ""},
		{"copy", time.Minute, nil, []string{reportCall, readCall, deleteCall}, ""},
		{"slow removal", time.Minute, func(p *process) (int, string) { p.sleep(20 * time.Second); return 0, "" }, []string{reportCall, readCall, deleteCall}, ""},
		{"removal", time.Minute, fails("rm: denied\n"), []string{reportCall, readCall, deleteCall}, "Bug report: the panel closed: the file in the guest stays: rm: denied"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServer()
				s.commands["bugreportz"] = writesReport("OK:"+guestReport+"\n", 30*time.Second)
				s.commands["cat"] = func(p *process) (int, string) { p.write(zip); return endless(p) }
				if tt.remove != nil {
					s.commands["sh"] = tt.remove
				}
				b := start(t, s)
				b.Report()
				b.wait(tt.wait)
				b.Close()
				b.wait(0)
				b.requests(tt.requests...)
				if err := b.Finish(); err == nil != (tt.error == "") || err != nil && !strings.Contains(err.Error(), tt.error) {
					t.Errorf("the panel gives the error %v, want %q", err, tt.error)
				}
				if !b.ended() || s.open != 0 || s.kills != 1 {
					t.Errorf("the panel ended: %v, %d connections are open, and %d commands got SIGKILL; want true, 0, and 1", b.ended(), s.open, s.kills)
				}
				b.files(nil)
			})
		})
	}

	// Each command of a guest that hangs ends some time after its SIGKILL. The user still learns that the file stays.
	hangs := func(p *process) (int, string) { <-p.killed; time.Sleep(2 * time.Second); return 1, "" }
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["bugreportz"] = writesReport("OK:"+guestReport+"\n", 30*time.Second)
		s.commands["cat"] = func(p *process) (int, string) { p.write(zip); return hangs(p) }
		s.commands["sh"] = hangs
		b := start(t, s)
		b.Report()
		b.wait(time.Minute)
		if err := b.Finish(); err == nil || !strings.Contains(err.Error(), "the file in the guest stays: no answer in 30 s") {
			t.Errorf("the panel gives the error %v when the removal has no answer", err)
		}
		b.wait(time.Minute)
	})
}
