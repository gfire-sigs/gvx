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
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/hvtest"
	"z.gfire.dev/gvx/pkg/gvx"
)

// The measurements of Phase 3 of docs/moonshot-external-synchrony.md. Each
// workload runs on an ext4lite volume, without and with the ExternalSync
// option. The test reports the medians. It makes no assertion about them.
const (
	measureEnv       = "GVX_E2E_EXTERNAL_SYNC_MEASURE"
	measureRoundsEnv = "GVX_E2E_EXTERNAL_SYNC_MEASURE_ROUNDS"
	measureOnlyEnv   = "GVX_E2E_EXTERNAL_SYNC_MEASURE_ONLY"
)

// measureWorkload is one workload. Its script prints a line
// "RESULT <metric> <value>" for each number that it measures.
type measureWorkload struct {
	name  string
	image string
	net   gvx.NetworkMode
	// privileged gives the three rights that a nested Docker daemon needs.
	privileged bool
	// guestPath is the mount point of the volume.
	guestPath string
	script    string
	// guestPort is the port of a service of the guest. The sandbox publishes
	// it on the host, and client runs against the host address.
	guestPort uint16
	// client runs on the host while the guest runs. It returns its own
	// results. The guest prints "READY" before the client starts.
	client  func(t *testing.T, addr string) map[string]float64
	timeout time.Duration
	// scope is the scope of the output gate for the run with the option.
	scope gvx.ExternalSyncScope
}

// measureClock returns shell text that puts the uptime of the guest, in
// hundredths of a second, into the variable name.
func measureClock(name string) string {
	return name + `=$(awk '{printf "%d", $1*100}' /proc/uptime)`
}

// measureSpan returns shell text that prints the seconds between the clock
// variables t0 and t1 as the metric name.
func measureSpan(metric string) string {
	return `awk -v a=$t0 -v b=$t1 'BEGIN{printf "RESULT ` + metric + ` %.2f\n", (b-a)/100}'`
}

// The Python sources of three workloads.
const (
	measureSQLite = `import sqlite3, sys, time
def run(mode, n):
    db = sqlite3.connect('/data/' + mode + '.db', isolation_level=None)
    db.execute('pragma journal_mode=' + mode)
    db.execute('pragma synchronous=full')
    db.execute('create table t(n integer primary key, pad text)')
    start = time.monotonic()
    for i in range(n):
        db.execute('begin')
        db.execute('insert into t values(?, ?)', (i, 'x' * 200))
        db.execute('commit')
    print('RESULT sqlite_%s_commits_per_s %.1f' % (mode, n / (time.monotonic() - start)))
    db.close()
run('wal', 2000)
run('delete', 1000)
`
	// The service commits one row for each request line, and it answers
	// after the commit. Its client is outside the sandbox.
	measureService = `import socket, sqlite3, threading
db = sqlite3.connect('/data/s.db', isolation_level=None, check_same_thread=False)
db.execute('pragma journal_mode=wal')
db.execute('pragma synchronous=full')
db.execute('create table t(n integer primary key autoincrement, pad text)')
lock = threading.Lock()
def serve(conn):
    f = conn.makefile('rwb', buffering=0)
    for line in f:
        if line.strip() == b'quit':
            print('DONE', flush=True)
            import os
            os._exit(0)
        with lock:
            db.execute('begin')
            db.execute('insert into t(pad) values(?)', ('x' * 200,))
            db.execute('commit')
        f.write(b'ok\n')
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', 8080))
s.listen(64)
print('READY', flush=True)
while True:
    c, _ = s.accept()
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    threading.Thread(target=serve, args=(c,), daemon=True).start()
`
	// One thread calls fsync without a pause. A second thread prints the
	// time every 2 ms. The host compares the time of each line with the
	// time at which it gets the line.
	measureChatty = `import os, sys, threading, time
stop = False
def syncer():
    fd = os.open('/data/f', os.O_CREAT | os.O_WRONLY, 0o644)
    n = 0
    while not stop:
        os.pwrite(fd, b'x' * 4096, 0)
        os.fsync(fd)
        n += 1
    print('RESULT chatty_fsync_per_s %.1f' % (n / 6.0), flush=True)
th = threading.Thread(target=syncer)
th.start()
end = time.time() + 6
while time.time() < end:
    sys.stdout.write('STAMP %.6f\n' % time.time())
    sys.stdout.flush()
    time.sleep(0.002)
stop = True
th.join()
`
	// The same work in two processes that share no data. The first process
	// of the guest starts both, so it is the creator of neither output.
	measureChattyProcesses = `import os, sys, time
def printer():
    end = time.time() + 6
    while time.time() < end:
        sys.stdout.write('STAMP %.6f\n' % time.time())
        sys.stdout.flush()
        time.sleep(0.002)
def syncer():
    fd = os.open('/data/f', os.O_CREAT | os.O_WRONLY, 0o644)
    end = time.time() + 6
    n = 0
    while time.time() < end:
        os.pwrite(fd, b'x' * 4096, 0)
        os.fsync(fd)
        n += 1
    print('RESULT chatty_fsync_per_s %.1f' % (n / 6.0), flush=True)
for work in (printer, syncer):
    if os.fork() == 0:
        work()
        os._exit(0)
os.wait()
os.wait()
`
)

func measureWorkloads() []measureWorkload {
	return []measureWorkload{
		{
			name:      "pgbench",
			image:     "postgres:16.6-alpine",
			guestPath: "/data",
			script: `set -e
chown postgres:postgres /data
cd /tmp
su-exec postgres initdb -D /data/pg -A trust >/dev/null
su-exec postgres pg_ctl -D /data/pg -o "-c listen_addresses='' -c unix_socket_directories=/tmp" -w -l /tmp/pg.log start >/dev/null || { cat /tmp/pg.log; exit 1; }
su-exec postgres createdb -h /tmp bench
su-exec postgres pgbench -h /tmp -i -s 2 -q bench >/dev/null 2>&1
tps() { su-exec postgres pgbench -h /tmp -n "$@" bench 2>&1 | awk '/^tps = /{print $3}'; }
echo "RESULT pgbench_1_client_tps $(tps -c 1 -t 1500)"
echo "RESULT pgbench_8_clients_tps $(tps -c 8 -j 2 -t 400)"
su-exec postgres pg_ctl -D /data/pg -m fast -w stop >/dev/null
`,
		},
		{
			name:      "sqlite",
			image:     "python:3.13-slim-trixie",
			guestPath: "/data",
			script:    "python3 -c \"$PY\"\n",
		},
		{
			name:      "apt-get install",
			image:     "python:3.13-slim-trixie",
			net:       gvx.NetModeNAT,
			guestPath: "/data",
			// The root file system of the guest is in memory, and the root
			// volume has no option. The script therefore copies the root
			// file system to the volume and installs there. The download is
			// not a part of the measured time.
			script: `set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq --download-only git make patch curl >/dev/null
mkdir /data/root
cp -ax / /data/root
` + measureClock("t0") + `
chroot /data/root apt-get install -y -qq --no-download git make patch curl >/tmp/apt.log 2>&1 || { tail -n 30 /tmp/apt.log; exit 1; }
` + measureClock("t1") + `
chroot /data/root git --version >/dev/null
` + measureSpan("apt_install_s") + `
echo "RESULT apt_packages $(grep -c '^Setting up' /tmp/apt.log)"
`,
			timeout: 20 * time.Minute,
		},
		{
			name:      "pip install",
			image:     "python:3.13-slim-trixie",
			net:       gvx.NetModeNAT,
			guestPath: "/data",
			script: `set -e
pip download -q --disable-pip-version-check -d /tmp/wheels flask requests numpy >/dev/null 2>&1
` + measureClock("t0") + `
pip install -q --disable-pip-version-check --no-index --find-links /tmp/wheels --target /data/site flask requests numpy >/tmp/pip.log 2>&1 || { tail -n 30 /tmp/pip.log; exit 1; }
` + measureClock("t1") + `
PYTHONPATH=/data/site python3 -c 'import flask, requests, numpy'
` + measureSpan("pip_install_s") + `
`,
			timeout: 20 * time.Minute,
		},
		{
			name:       "nested docker build",
			image:      "docker:dind",
			net:        gvx.NetModeNAT,
			privileged: true,
			guestPath:  "/var/lib/docker",
			script: `set -eu
dockerd-entrypoint.sh --tls=false >/tmp/dockerd.log 2>&1 &
i=0
until docker info >/dev/null 2>&1; do
  i=$((i+1)); [ $i -gt 180 ] && { tail -n 60 /tmp/dockerd.log; exit 1; }
  sleep 1
done
echo "RESULT docker_storage_driver_is_overlay $(docker info --format '{{.Driver}}' | grep -c overlay || true)"
docker pull -q alpine:3.20 >/dev/null
mkdir -p /tmp/ctx
i=0
while [ $i -lt 40 ]; do head -c 262144 /dev/urandom > /tmp/ctx/blob$i; i=$((i+1)); done
cat <<'DOCKERFILE' > /tmp/ctx/Dockerfile
FROM alpine:3.20
RUN apk add --no-cache git make
COPY blob* /srv/
RUN for i in 1 2 3 4 5 6 7 8; do echo $i > /srv/step$i; done
RUN cat /srv/blob1 /srv/blob2 > /srv/joined
CMD ["cat", "/srv/step8"]
DOCKERFILE
` + measureClock("t0") + `
docker build -q --no-cache -t measured /tmp/ctx >/tmp/build.log 2>&1 || { tail -n 40 /tmp/build.log; exit 1; }
` + measureClock("t1") + `
[ "$(docker run --rm measured)" = 8 ]
` + measureSpan("docker_build_s") + `
`,
			timeout: 25 * time.Minute,
		},
		{
			name:      "service with a client outside",
			image:     "python:3.13-slim-trixie",
			net:       gvx.NetModeNAT,
			guestPath: "/data",
			script:    "python3 -c \"$PY\"\n",
			guestPort: 8080,
			client:    measureServiceClient,
		},
		{
			name:      "output during fsync calls",
			image:     "python:3.13-slim-trixie",
			guestPath: "/data",
			script:    "python3 -u -c \"$PY\"\n",
		},
		{
			name:      "output of another process, sandbox scope",
			image:     "python:3.13-slim-trixie",
			guestPath: "/data",
			script:    "python3 -u -c \"$PY\"\n",
			scope:     gvx.ExternalSyncScopeSandbox,
		},
		{
			name:      "output of another process, process scope",
			image:     "python:3.13-slim-trixie",
			guestPath: "/data",
			script:    "python3 -u -c \"$PY\"\n",
			scope:     gvx.ExternalSyncScopeProcess,
		},
	}
}

// measurePython returns the Python source of a workload, or "".
func measurePython(name string) string {
	switch name {
	case "sqlite":
		return measureSQLite
	case "service with a client outside":
		return measureService
	case "output during fsync calls":
		return measureChatty
	case "output of another process, sandbox scope", "output of another process, process scope":
		return measureChattyProcesses
	}
	return ""
}

// measureServiceClient sends requests to the commit service at addr. It
// measures one connection, and then 8 connections at the same time.
func measureServiceClient(t *testing.T, addr string) map[string]float64 {
	t.Helper()
	run := func(conns, each int) float64 {
		var wg sync.WaitGroup
		errs := make(chan error, conns)
		start := time.Now()
		for c := 0; c < conns; c++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
				if err != nil {
					errs <- err
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
				r := bufio.NewReader(conn)
				for i := 0; i < each; i++ {
					if _, err := conn.Write([]byte("commit\n")); err != nil {
						errs <- err
						return
					}
					line, err := r.ReadString('\n')
					if err != nil || line != "ok\n" {
						errs <- fmt.Errorf("answer %q: %v", line, err)
						return
					}
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Errorf("service client: %v", err)
		}
		return float64(conns*each) / time.Since(start).Seconds()
	}
	results := map[string]float64{
		"service_1_client_commits_per_s":  run(1, 600),
		"service_8_clients_commits_per_s": run(8, 150),
	}
	if conn, err := net.DialTimeout("tcp", addr, 10*time.Second); err == nil {
		_, _ = conn.Write([]byte("quit\n"))
		_, _ = io.Copy(io.Discard, conn)
		conn.Close()
	}
	return results
}

// measureOutput collects the standard output of a measured guest. It sends
// on ready when the guest prints "READY", and it records the delay of each
// "STAMP <unix time>" line.
type measureOutput struct {
	mu     sync.Mutex
	buf    []byte
	all    bytes.Buffer
	ready  chan struct{}
	once   sync.Once
	delays []float64
}

func (m *measureOutput) Write(p []byte) (int, error) {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.all.Write(p)
	m.buf = append(m.buf, p...)
	for {
		i := bytes.IndexByte(m.buf, '\n')
		if i < 0 {
			return len(p), nil
		}
		line := string(m.buf[:i])
		m.buf = m.buf[i+1:]
		if line == "READY" {
			m.once.Do(func() { close(m.ready) })
		}
		if rest, ok := strings.CutPrefix(line, "STAMP "); ok {
			if stamp, err := strconv.ParseFloat(rest, 64); err == nil {
				m.delays = append(m.delays, (float64(now.UnixNano())/1e9-stamp)*1000)
			}
		}
	}
}

// measureOnce runs w in a new sandbox on a new volume and returns its
// results.
func measureOnce(t *testing.T, w measureWorkload, external bool) map[string]float64 {
	t.Helper()
	volDir := t.TempDir()
	if _, err := (gvx.VolumeStore{VolumeDir: volDir}).Create("data", gvx.DriverExt4lite); err != nil {
		t.Fatal(err)
	}
	timeout := w.timeout
	if timeout == 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out := &measureOutput{ready: make(chan struct{})}
	var stderr bytes.Buffer
	cfg := gvx.Config{
		Platform:    autoPlatform(),
		NetworkMode: gvx.NetModeNone,
		OCIImage:    w.image,
		OCICacheDir: sharedCacheDir(t),
		VolumeDir:   volDir,
		Mounts: []gvx.Mount{{
			Kind: gvx.MountVolume, VolumeName: "data", GuestPath: w.guestPath,
			SizeBytes: 8 << 30, ExternalSync: external,
		}},
		Entrypoint:          []string{"sh", "-c"},
		EntrypointSet:       true,
		Cmd:                 []string{w.script},
		Envv:                []string{"PY=" + measurePython(w.name), "DOCKER_TLS_CERTDIR="},
		Stdout:              out,
		Stderr:              &stderr,
		DisableHostLockdown: true,
	}
	if external {
		cfg.ExternalSyncScope = w.scope
	}
	if w.net != "" {
		cfg.NetworkMode = w.net
	}
	if w.privileged {
		cfg.NetRaw, cfg.AllowPacketSocketWrite, cfg.AllowSUID = true, true, true
	}
	if w.guestPort != 0 {
		cfg.PortForwards = []gvx.PortForward{{HostPort: 0, GuestPort: w.guestPort, Protocol: "tcp", BindAddress: "127.0.0.1"}}
	}
	sb, err := gvx.New(ctx, cfg)
	if err != nil {
		t.Fatalf("%s: gvx.New: %v", w.name, err)
	}
	results := map[string]float64{}
	clientDone := make(chan struct{})
	if w.client != nil {
		var addr string
		for _, p := range sb.PublishedPorts() {
			if p.GuestPort == w.guestPort {
				addr = net.JoinHostPort(p.HostAddr, strconv.Itoa(int(p.HostPort)))
			}
		}
		go func() {
			defer close(clientDone)
			select {
			case <-out.ready:
			case <-ctx.Done():
				return
			}
			for k, v := range w.client(t, addr) {
				results[k] = v
			}
		}()
	} else {
		close(clientDone)
	}
	code, runErr := sb.Run(ctx)
	cancel()
	<-clientDone
	closeErr := sb.Close()
	out.mu.Lock()
	defer out.mu.Unlock()
	if runErr != nil || code != 0 || closeErr != nil {
		t.Fatalf("%s (external %t): Run = (%d, %v), Close = %v\nstdout:\n%s\nstderr:\n%s", w.name, external, code, runErr, closeErr, tail(out.all.String()), tail(stderr.String()))
	}
	for _, line := range strings.Split(out.all.String(), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "RESULT" {
			v, err := strconv.ParseFloat(f[2], 64)
			if err != nil {
				t.Fatalf("%s: result line %q: %v", w.name, line, err)
			}
			results[f[1]] = v
		}
	}
	if len(out.delays) > 0 {
		d := append([]float64(nil), out.delays...)
		sort.Float64s(d)
		results["output_delay_median_ms"] = d[len(d)/2]
		results["output_delay_p99_ms"] = d[len(d)*99/100]
		results["output_delay_max_ms"] = d[len(d)-1]
	}
	if len(results) == 0 {
		t.Fatalf("%s: the guest printed no result\nstdout:\n%s\nstderr:\n%s", w.name, tail(out.all.String()), tail(stderr.String()))
	}
	return results
}

func measureMedian(v []float64) float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	return s[len(s)/2]
}

// TestE2EExternalSyncMeasure runs the workloads of the proposal on a volume
// without and with the ExternalSync option, and it logs the medians.
func TestE2EExternalSyncMeasure(t *testing.T) {
	if os.Getenv(measureEnv) != "1" {
		t.Skipf("the measurements need about 8 minutes, container images, and the network: set %s=1", measureEnv)
	}
	if !hvtest.Available() {
		t.Skip("the measurements need a hypervisor")
	}
	requireRegistry(t)
	rounds := 3
	if v := os.Getenv(measureRoundsEnv); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("%s=%q is not a count", measureRoundsEnv, v)
		}
		rounds = n
	}
	only := os.Getenv(measureOnlyEnv)
	for _, w := range measureWorkloads() {
		if only != "" && !strings.Contains(","+only+",", ","+w.name+",") {
			continue
		}
		t.Run(strings.ReplaceAll(w.name, " ", "-"), func(t *testing.T) {
			values := map[bool]map[string][]float64{false: {}, true: {}}
			for r := 0; r < rounds; r++ {
				for _, external := range []bool{false, true} {
					for k, v := range measureOnce(t, w, external) {
						values[external][k] = append(values[external][k], v)
					}
				}
			}
			var metrics []string
			for k := range values[false] {
				metrics = append(metrics, k)
			}
			sort.Strings(metrics)
			for _, k := range metrics {
				normal, external := measureMedian(values[false][k]), measureMedian(values[true][k])
				ratio := 0.0
				if normal != 0 {
					ratio = external / normal
				}
				t.Logf("MEASURE | %s | %s | %.2f | %.2f | %.2f | %v | %v", w.name, k, normal, external, ratio, values[false][k], values[true][k])
			}
		})
	}
}
