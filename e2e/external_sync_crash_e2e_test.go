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

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/hosttrace"
	"z.gfire.dev/gvx/internal/hvtest"
	"z.gfire.dev/gvx/pkg/gvx"
)

// The crash recovery tests of docs/moonshot-external-synchrony.md, Section
// 7.4. A database runs in a sandbox on volumes with sync=external and commits
// rows. The guest prints a line after each commit, and that line is an output
// behind the gate. The test reads the position of the host file log when it
// sees the line. It then builds the volume images that a loss of power at
// that position can leave, starts the database on them in a new sandbox, and
// makes sure that every row is there whose line it saw.
//
// Each engine runs with its log and its data on one volume, and with the two
// on two volumes. The second run needs the order that the host barrier gives
// between two files of one device.
//
// The tests need container images from the public registry and several
// minutes, so they run only with GVX_E2E_CRASH_RECOVERY=1. The loss of power
// is a model (internal/hosttrace). No test cuts the power of real hardware.

const crashRecoveryEnv = "GVX_E2E_CRASH_RECOVERY"

// crashCommits is the number of rows that the workload commits.
const crashCommits = 120

type crashEngine struct {
	name  string
	image string
	// workload returns the shell script that makes the database and commits
	// crashCommits rows. It prints "ACK n" after the commit of row n, and
	// "DONE" at the end. With two volumes, the log of the engine is on /log.
	workload func(two bool) string
	// recover returns the shell script that starts the database after the
	// loss of power. It prints "ROW n" for each row, "BAD ..." for a row or
	// a check that is wrong, and "RECOVERED" at the end.
	recover func(two bool) string
	// shell is the argv prefix that runs a script.
	shell []string
}

func crashEngines() []crashEngine {
	pgStart := `su-exec postgres pg_ctl -D /data/pg -o "-c listen_addresses='' -c unix_socket_directories=/tmp -c shared_buffers=16MB" -w -l /tmp/pg.log start >/dev/null || { cat /tmp/pg.log; exit 1; }
q() { su-exec postgres psql -h /tmp -qAt -v ON_ERROR_STOP=1 -c "$1"; }
`
	maria := func(two bool) string {
		logDir := ""
		if two {
			logDir = " --innodb-log-group-home-dir=/log/redo"
		}
		return `mariadbd --user=mysql --datadir=/data/mysql` + logDir + ` --skip-networking --socket=/tmp/m.sock --innodb-flush-method=fsync --innodb-use-native-aio=0 --innodb-buffer-pool-size=32M --log-error=/tmp/m.err &
n=0
until mariadb -S /tmp/m.sock -e 'select 1' >/dev/null 2>&1; do
  n=$((n+1))
  if [ $n -gt 300 ]; then cat /tmp/m.err; exit 1; fi
  sleep 0.2
done
q() { mariadb -S /tmp/m.sock -N -B -e "$1"; }
`
	}
	loop := func(insert, checkpoint string) string {
		return fmt.Sprintf(`i=1
while [ $i -le %d ]; do
  %s
  echo "ACK $i"
  if [ $((i %% 20)) -eq 0 ]; then %s; fi
  i=$((i+1))
done
echo DONE
`, crashCommits, insert, checkpoint)
	}
	return []crashEngine{
		{
			name:  "postgresql",
			image: "postgres:16.6-alpine",
			shell: []string{"sh", "-c"},
			workload: func(two bool) string {
				wal, own := "", "/data"
				if two {
					wal, own = " --waldir=/log/pg_wal", "/data /log"
				}
				return "set -e\nchown postgres:postgres " + own + "\ncd /tmp\n" +
					"su-exec postgres initdb -D /data/pg" + wal + " -A trust >/dev/null\n" + pgStart +
					`q "create table t(n int primary key, pad text)"` + "\n" +
					loop(`q "insert into t values($i, repeat('x', 200))"`, `q "checkpoint"`)
			},
			recover: func(bool) string {
				return "set -e\ncd /tmp\nrm -f /data/pg/postmaster.pid\n" + pgStart +
					`q "select 'ROW ' || n from t where pad = repeat('x', 200) order by n"
q "select 'BAD row ' || n from t where pad <> repeat('x', 200)"
q "create extension if not exists amcheck"
q "select 'BAD heap ' || msg from verify_heapam('t')"
q "select bt_index_check('t_pkey', true)" >/dev/null
echo RECOVERED
`
			},
		},
		{
			name:  "innodb",
			image: "mariadb:11.4",
			shell: []string{"sh", "-c"},
			workload: func(two bool) string {
				dirs, logDir := "/data/mysql", ""
				if two {
					dirs, logDir = "/data/mysql /log/redo", " --innodb-log-group-home-dir=/log/redo"
				}
				return "set -e\nmkdir -p " + dirs + "\nchown -R mysql:mysql " + dirs + "\ncd /tmp\n" +
					"mariadb-install-db --user=mysql --datadir=/data/mysql" + logDir + " --innodb-flush-method=fsync --innodb-use-native-aio=0 >/tmp/install.log 2>&1 || { cat /tmp/install.log; exit 1; }\n" +
					maria(two) +
					`q "create database app; create table app.t(n int primary key, pad varchar(255)) engine=innodb"` + "\n" +
					loop(`q "insert into app.t values($i, repeat('x', 200))"`, `q "flush tables app.t for export; unlock tables"`)
			},
			recover: func(two bool) string {
				return "set -e\ncd /tmp\n" + maria(two) +
					`q "select concat('ROW ', n) from app.t where pad = repeat('x', 200) order by n"
q "select concat('BAD row ', n) from app.t where pad <> repeat('x', 200)"
checked=$(q "check table app.t extended") || { echo "BAD check table failed"; exit 1; }
echo "$checked" | grep -q 'status[[:space:]]*OK' || echo "BAD check table: $checked"
echo RECOVERED
`
			},
		},
		{
			name:  "sqlite",
			image: "python:3.13-slim-trixie",
			shell: []string{"python3", "-c"},
			workload: func(two bool) string {
				// One volume: the write-ahead log of SQLite. Two volumes: one
				// transaction over two database files, which SQLite makes
				// atomic with a journal for each file and one super-journal.
				open := `db = sqlite3.connect('/data/a.db', isolation_level=None)
db.execute('pragma journal_mode=wal')
db.execute('pragma synchronous=full')
db.execute('create table t(n integer primary key, pad text)')
`
				insert := `    db.execute('insert into t values(?, ?)', (i, 'x' * 200))
`
				checkpoint := `        db.execute('pragma wal_checkpoint(truncate)').fetchall()
`
				if two {
					open = `db = sqlite3.connect('/data/a.db', isolation_level=None)
db.execute("attach database '/log/b.db' as b")
db.execute('pragma journal_mode=delete').fetchall()
db.execute('pragma synchronous=full')
db.execute('pragma b.synchronous=full')
db.execute('create table t(n integer primary key, pad text)')
db.execute('create table b.u(n integer primary key, pad text)')
`
					insert += `    db.execute('insert into b.u values(?, ?)', (i, 'y' * 200))
`
					checkpoint = `        pass
`
				}
				return "import sqlite3\n" + open +
					fmt.Sprintf("for i in range(1, %d + 1):\n    db.execute('begin immediate')\n", crashCommits) +
					insert +
					"    db.execute('commit')\n    print('ACK', i, flush=True)\n    if i % 20 == 0:\n" +
					checkpoint +
					"print('DONE', flush=True)\n"
			},
			recover: func(two bool) string {
				s := `import sqlite3
db = sqlite3.connect('/data/a.db', isolation_level=None)
`
				if two {
					s += `db.execute("attach database '/log/b.db' as b")
`
				}
				s += `for (line,) in db.execute('pragma integrity_check'):
    if line != 'ok':
        print('BAD', line)
rows = [n for (n,) in db.execute("select n from t where pad = ? order by n", ('x' * 200,))]
for (n,) in db.execute("select n from t where pad <> ?", ('x' * 200,)):
    print('BAD row', n)
`
				if two {
					s += `for (line,) in db.execute('pragma b.integrity_check'):
    if line != 'ok':
        print('BAD', line)
other = [n for (n,) in db.execute("select n from b.u where pad = ? order by n", ('y' * 200,))]
if other != rows:
    print('BAD the two files differ:', len(rows), 'rows and', len(other), 'rows')
`
				}
				return s + `for n in rows:
    print('ROW', n)
print('RECOVERED', flush=True)
`
			},
		},
	}
}

// ackLog is the stdout of the workload. It records the position of the host
// file log at each "ACK n" line.
type ackLog struct {
	mu   sync.Mutex
	log  *hosttrace.Log
	buf  []byte
	all  bytes.Buffer
	acks []crashAck
	done bool
}

type crashAck struct {
	row int
	at  uint64
}

func (a *ackLog) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.all.Write(p)
	a.buf = append(a.buf, p...)
	for {
		i := bytes.IndexByte(a.buf, '\n')
		if i < 0 {
			return len(p), nil
		}
		line := strings.TrimSpace(string(a.buf[:i]))
		a.buf = a.buf[i+1:]
		if rest, ok := strings.CutPrefix(line, "ACK "); ok {
			if row, err := strconv.Atoi(rest); err == nil {
				a.acks = append(a.acks, crashAck{row: row, at: a.log.Now()})
			}
		}
		if line == "DONE" {
			a.done = true
		}
	}
}

func crashVolumes(two bool) []string {
	if two {
		return []string{"data", "log"}
	}
	return []string{"data"}
}

func crashMounts(two bool) []gvx.Mount {
	var mounts []gvx.Mount
	for _, name := range crashVolumes(two) {
		mounts = append(mounts, gvx.Mount{Kind: gvx.MountVolume, VolumeName: name, GuestPath: "/" + name, ExternalSync: true})
	}
	return mounts
}

// runCrashSandbox runs script in the image of eng on the volumes of volDir.
func runCrashSandbox(t *testing.T, eng crashEngine, two bool, volDir, script string, stdout *ackLog, out *bytes.Buffer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var stderr bytes.Buffer
	cfg := gvx.Config{
		Platform:            autoPlatform(),
		NetworkMode:         gvx.NetModeNone,
		OCIImage:            eng.image,
		OCICacheDir:         sharedCacheDir(t),
		VolumeDir:           volDir,
		Mounts:              crashMounts(two),
		Argv:                append(append([]string(nil), eng.shell...), script),
		Stderr:              &stderr,
		DisableHostLockdown: true,
	}
	if stdout != nil {
		cfg.Stdout = stdout
	} else {
		cfg.Stdout = out
	}
	sb, err := gvx.New(ctx, cfg)
	if err != nil {
		t.Fatalf("gvx.New(%s): %v", eng.image, err)
	}
	code, runErr := sb.Run(ctx)
	closeErr := sb.Close()
	if runErr != nil || code != 0 || closeErr != nil {
		text := ""
		if stdout != nil {
			text = stdout.all.String()
		} else {
			text = out.String()
		}
		t.Fatalf("%s: Run = (%d, %v), Close = %v\nstdout:\n%s\nstderr:\n%s", eng.name, code, runErr, closeErr, tail(text), tail(stderr.String()))
	}
}

func tail(s string) string {
	const keep = 4000
	if len(s) > keep {
		return "..." + s[len(s)-keep:]
	}
	return s
}

func TestE2EExternalSyncCrashRecovery(t *testing.T) {
	if os.Getenv(crashRecoveryEnv) != "1" {
		t.Skipf("the crash recovery tests need several minutes and container images: set %s=1", crashRecoveryEnv)
	}
	if !hvtest.Available() {
		t.Skip("no hardware hypervisor on this host")
	}
	requireRegistry(t)
	for _, eng := range crashEngines() {
		for _, two := range []bool{false, true} {
			name := eng.name + "/one-volume"
			if two {
				name = eng.name + "/two-volumes"
			}
			t.Run(name, func(t *testing.T) { runCrashCase(t, eng, two) })
		}
	}
}

func runCrashCase(t *testing.T, eng crashEngine, two bool) {
	volDir := t.TempDir()
	store := gvx.VolumeStore{VolumeDir: volDir}
	for _, name := range crashVolumes(two) {
		if _, err := store.Create(name, gvx.DriverExt4lite); err != nil {
			t.Fatalf("create volume %s: %v", name, err)
		}
	}
	// The sandbox can open a volume file by its resolved path.
	resolved, err := filepath.EvalSymlinks(volDir)
	if err != nil {
		t.Fatal(err)
	}
	log, err := hosttrace.Start(func(path string) bool {
		dir := filepath.Dir(path)
		return dir == volDir || dir == resolved
	})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Stop()
	acks := &ackLog{log: log}
	start := time.Now()
	runCrashSandbox(t, eng, two, volDir, eng.workload(two), acks, nil)
	log.Stop()
	if !acks.done || len(acks.acks) != crashCommits {
		t.Fatalf("the workload reported %d commits and done=%t, want %d commits\nstdout:\n%s", len(acks.acks), acks.done, crashCommits, tail(acks.all.String()))
	}
	counts := log.Counts()
	t.Logf("%s: workload in %v, host calls: %d writes (%d MiB), %d flushes, %d barriers (%d with a flush)",
		eng.name, time.Since(start).Round(time.Millisecond), counts.Writes, counts.WriteBytes>>20, counts.Syncs, counts.Barriers, counts.FlushedBarriers)
	if counts.Writes == 0 || counts.Syncs == 0 {
		entries, _ := os.ReadDir(volDir)
		t.Fatalf("the log holds no host calls of the volumes: %+v (volume directory %s holds %v)", counts, volDir, entries)
	}
	if runtime.GOOS == "darwin" && counts.Barriers == counts.FlushedBarriers {
		// The option has an effect on macOS. Without a barrier that is not
		// a flush, the volume did not defer its host flush.
		t.Fatalf("the volumes did not defer the host flush: %+v", counts)
	}
	if counts.Overlaps != 0 {
		// The model applies the writes in the order of their starts. The
		// host gives no order to two writes of the same bytes that run at
		// the same time.
		t.Fatalf("the volumes made %d writes to bytes that another write changed at the same time", counts.Overlaps)
	}
	// The log must hold every call that changed a volume file.
	content := log.Content()
	for _, f := range log.Files() {
		host, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(content[f.Name()], host) {
			t.Fatalf("the content of the log differs from the volume file %s (%d bytes and %d bytes)", filepath.Base(f.Name()), len(content[f.Name()]), len(host))
		}
		n := f.Counts()
		t.Logf("%s: volume %s: %d writes (%d KiB), %d flushes, %d barriers, %d punches, %d size changes",
			eng.name, filepath.Base(f.Name()), n.Writes, n.WriteBytes>>10, n.Syncs, n.Barriers, n.Punches, n.SizeChanges)
		// Each layout must use each of its volumes. The engine syncs its
		// log, or its second database file, for each commit.
		if strings.HasPrefix(filepath.Base(f.Name()), "log.") && n.Barriers < crashCommits {
			t.Fatalf("%s: the volume of the log got %d barriers for %d commits", eng.name, n.Barriers, crashCommits)
		}
		if n.Barriers == 0 || n.WriteBytes < 1<<20 {
			t.Fatalf("%s: the engine did not use the volume %s: %+v", eng.name, filepath.Base(f.Name()), n)
		}
	}

	// The loss of power comes at the moment of an output, which is the
	// earliest moment that must keep its row.
	points := []int{0, crashCommits / 5, 2 * crashCommits / 5, 3 * crashCommits / 5, 4 * crashCommits / 5, crashCommits - 1}
	type variant struct {
		name string
		loss hosttrace.Loss
	}
	recoveries := 0
	for _, p := range points {
		ack := acks.acks[p]
		variants := []variant{
			{"only the durable writes", hosttrace.Loss{}},
			{"some later writes", hosttrace.Loss{Keep: 0.5}},
			{"most later writes", hosttrace.Loss{Keep: 0.9}},
			{"torn later writes", hosttrace.Loss{Keep: 0.5, Sectors: true}},
			{"few torn later writes", hosttrace.Loss{Keep: 0.1, Sectors: true}},
			{"all later writes but one", hosttrace.Loss{LoseOne: true}},
			{"all later writes but another one", hosttrace.Loss{LoseOne: true}},
			{"one later write", hosttrace.Loss{KeepOne: true}},
			{"another later write", hosttrace.Loss{KeepOne: true}},
		}
		for i, v := range variants {
			if i > 0 {
				// Each position and each variant has its own selection.
				v.loss.Rand = rand.New(rand.NewSource(int64(p)*1000 + int64(i)))
			}
			v.loss.At = ack.at
			what := fmt.Sprintf("%s, loss of power at the output of row %d, %s", eng.name, ack.row, v.name)
			rows := recoverAfterLoss(t, eng, two, log, v.loss, what)
			recoveries++
			// The commits are in sequence, so the rows are 1 to some k, and
			// k is at least the row whose output the test saw.
			for i, n := range rows {
				if n != i+1 {
					t.Fatalf("%s: the rows are not a sequence from 1: %v", what, rows)
				}
			}
			if len(rows) < ack.row {
				t.Fatalf("%s: the database holds %d rows, but the sandbox reported the commit of row %d", what, len(rows), ack.row)
			}
		}
	}
	t.Logf("%s: %d recoveries passed", eng.name, recoveries)
}

// recoverAfterLoss writes the images of the loss into a new volume
// directory, starts the database there, and returns its rows.
func recoverAfterLoss(t *testing.T, eng crashEngine, two bool, log *hosttrace.Log, loss hosttrace.Loss, what string) []int {
	t.Helper()
	dir, err := os.MkdirTemp("", "gvx-crash-recovery-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	store := gvx.VolumeStore{VolumeDir: dir}
	for _, name := range crashVolumes(two) {
		if _, err := store.Create(name, gvx.DriverExt4lite); err != nil {
			t.Fatalf("create volume %s: %v", name, err)
		}
	}
	images := log.PowerLoss(loss)
	if len(images) != len(crashVolumes(two)) {
		t.Fatalf("%s: the log holds %d volume files, want %d", what, len(images), len(crashVolumes(two)))
	}
	for path, image := range images {
		target := filepath.Join(dir, filepath.Base(path))
		if _, err := os.Stat(target); err != nil {
			t.Fatalf("%s: the new volume directory has no file for %s: %v", what, filepath.Base(path), err)
		}
		if err := os.WriteFile(target, image, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	runCrashSandbox(t, eng, two, dir, eng.recover(two), nil, &out)
	var rows []int
	recovered := false
	for _, line := range strings.Split(out.String(), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ROW "):
			n, err := strconv.Atoi(strings.TrimPrefix(line, "ROW "))
			if err != nil {
				t.Fatalf("%s: bad line %q", what, line)
			}
			rows = append(rows, n)
		case strings.HasPrefix(line, "BAD"):
			t.Fatalf("%s: the recovered database reports %q", what, line)
		case line == "RECOVERED":
			recovered = true
		}
	}
	if !recovered {
		t.Fatalf("%s: the recovery did not end\nstdout:\n%s", what, tail(out.String()))
	}
	return rows
}

// TestE2EExternalSyncCallsShareHostFlushes makes sure that a guest with many
// sync calls and no output between them gets few host flushes. A host flush that
// runs makes each barrier of the device wait for it, so a flush for each
// sync call gives the guest the cost of a flush again.
func TestE2EExternalSyncCallsShareHostFlushes(t *testing.T) {
	if os.Getenv(crashRecoveryEnv) != "1" {
		t.Skipf("the test needs a container image: set %s=1", crashRecoveryEnv)
	}
	if !hvtest.Available() {
		t.Skip("the test needs a hypervisor")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("a volume defers its host flush on macOS only")
	}
	requireRegistry(t)
	const syncs = 400
	volDir := t.TempDir()
	if _, err := (gvx.VolumeStore{VolumeDir: volDir}).Create("data", gvx.DriverExt4lite); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(volDir)
	if err != nil {
		t.Fatal(err)
	}
	log, err := hosttrace.Start(func(path string) bool {
		dir := filepath.Dir(path)
		return dir == volDir || dir == resolved
	})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Stop()
	eng := crashEngine{name: "sync calls without an output", image: "python:3.13-slim-trixie", shell: []string{"python3", "-c"}}
	script := fmt.Sprintf(`import os
fd = os.open('/data/f', os.O_CREAT | os.O_WRONLY, 0o644)
for i in range(%d):
    os.pwrite(fd, b'x' * 4096, 4096 * (i %% 16))
    os.fsync(fd)
print('DONE')
`, syncs)
	var out bytes.Buffer
	start := time.Now()
	runCrashSandbox(t, eng, false, volDir, script, nil, &out)
	elapsed := time.Since(start)
	log.Stop()
	if !strings.Contains(out.String(), "DONE") {
		t.Fatalf("the guest did not end its loop: %q", out.String())
	}
	n := log.Counts()
	t.Logf("%d sync calls of the guest: %d barriers and %d flushes of the host", syncs, n.Barriers, n.Syncs)
	if n.Barriers < syncs {
		t.Fatalf("the volume made %d barriers for %d sync calls", n.Barriers, syncs)
	}
	// Without an output a volume flushes once in each lag of 100 ms. The
	// limit allows two flushes in each lag of the run, and it is far below
	// one flush for each sync call.
	limit := max(10, int(elapsed/(50*time.Millisecond)))
	if n.Syncs > limit || n.Syncs > syncs/4 {
		t.Fatalf("the volume flushed the host file %d times for %d sync calls without an output in %v", n.Syncs, syncs, elapsed)
	}
}
