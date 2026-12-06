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

package main

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseProbe(t *testing.T) {
	for _, tc := range []struct {
		spec string
		want probe
	}{
		{"http:8080", probe{kind: probeHTTP, port: 8080, path: "/"}},
		{"http:8080/healthz?full=1", probe{kind: probeHTTP, port: 8080, path: "/healthz?full=1"}},
		{"tcp:5432", probe{kind: probeTCP, port: 5432}},
		{"delay:1m30s", probe{kind: probeDelay, delay: 90 * time.Second}},
	} {
		t.Run(tc.spec, func(t *testing.T) {
			got, err := parseProbe(tc.spec)
			if err != nil {
				t.Fatalf("parseProbe(%q) failed: %v", tc.spec, err)
			}
			tc.want.spec = tc.spec
			if got != tc.want {
				t.Errorf("parseProbe(%q) = %+v, want %+v", tc.spec, got, tc.want)
			}
		})
	}

	for _, spec := range []string{"8080", "udp:53", "http:", "http:/healthz", "http:8080/bad path", "http:8080/\x7f", "tcp:0", "tcp:65536", "tcp:http", "delay:0s", "delay:-1s", "delay:soon"} {
		t.Run("reject "+spec, func(t *testing.T) {
			if got, err := parseProbe(spec); err == nil {
				t.Errorf("parseProbe(%q) = %+v, want an error", spec, got)
			}
		})
	}
}

func TestParsePublishedPort(t *testing.T) {
	for _, tc := range []struct {
		spec string
		want publishedPort
	}{
		{"8080", publishedPort{container: 8080, guest: 8080}},
		{"80:8080", publishedPort{container: 80, guest: 8080}},
	} {
		got, err := parsePublishedPort(tc.spec)
		if err != nil || got != tc.want {
			t.Errorf("parsePublishedPort(%q) = %+v, %v; want %+v", tc.spec, got, err, tc.want)
		}
	}
	for _, spec := range []string{"", "http", "0:8080", "80:", ":8080", "127.0.0.1:80:8080", "8080/udp"} {
		if got, err := parsePublishedPort(spec); err == nil {
			t.Errorf("parsePublishedPort(%q) = %+v, want an error", spec, got)
		}
	}
}

func TestParseOptions(t *testing.T) {
	valid := []string{"-out", "ctx", "-publish", "80:8080", "-ready", "http:8080/healthz", "-ready", "delay:5s"}

	t.Run("image and guest command", func(t *testing.T) {
		args := append(slices.Clone(valid), "-run-arg=-e", "-run-arg=MODE=prod", "-restore-arg=--isolate-lan", "app:1.2", "serve", "-v")
		opts, err := parseOptions(args, "linux", io.Discard)
		if err != nil {
			t.Fatalf("parseOptions failed: %v", err)
		}
		if opts.image != "app:1.2" || !slices.Equal(opts.command, []string{"serve", "-v"}) {
			t.Errorf("image = %q, command = %q; want app:1.2 and [serve -v]", opts.image, opts.command)
		}
		if !slices.Equal(opts.runArgs, []string{"-e", "MODE=prod"}) || !slices.Equal(opts.restoreArgs, []string{"--isolate-lan"}) {
			t.Errorf("runArgs = %q, restoreArgs = %q", opts.runArgs, opts.restoreArgs)
		}
		if !slices.Equal(opts.publish, []publishedPort{{container: 80, guest: 8080}}) || len(opts.ready) != 2 {
			t.Errorf("publish = %+v, ready = %+v", opts.publish, opts.ready)
		}
		if opts.cpus != "1" || opts.base != defaultBaseImage || opts.user != defaultImageUser || !opts.verify || !opts.dockerfile {
			t.Errorf("defaults = %+v", opts)
		}
	})

	t.Run("local snapshot directory on a host that is not Linux", func(t *testing.T) {
		args := append(slices.Clone(valid), "-dockerfile=false", "app:1.2")
		if _, err := parseOptions(args, "darwin", io.Discard); err != nil {
			t.Errorf("parseOptions failed: %v", err)
		}
	})

	for _, tc := range []struct {
		name    string
		goos    string
		args    []string
		wantErr string
	}{
		{"no image", "linux", valid, "specify the IMAGE"},
		{"no output directory", "linux", []string{"-ready", "delay:1s", "app:1.2"}, "-out"},
		{"no readiness check", "linux", []string{"-out", "ctx", "app:1.2"}, "at least one -ready"},
		{"check of an unpublished port", "linux", []string{"-out", "ctx", "-publish", "8080", "-ready", "tcp:9090", "app:1.2"}, "no -publish flag names"},
		{"image for a host that is not Linux", "darwin", append(slices.Clone(valid), "app:1.2"), "only on a linux host"},
		{"zero timeout", "linux", append(slices.Clone(valid), "-ready-timeout=0s", "app:1.2"), "-ready-timeout"},
		{"empty cpus", "linux", append(slices.Clone(valid), "-cpus=", "app:1.2"), "-cpus"},
		{"non-numeric cpus", "linux", append(slices.Clone(valid), "-cpus=abc", "app:1.2"), "-cpus"},
		{"non-positive cpus", "linux", append(slices.Clone(valid), "-cpus=0", "app:1.2"), "-cpus"},
		{"duplicate container port", "linux", []string{"-out", "ctx", "-publish", "80:8080", "-publish", "80:9090", "-ready", "tcp:8080", "app:1.2"}, "duplicates container port 80"},
		{"duplicate guest port", "linux", []string{"-out", "ctx", "-publish", "80:8080", "-publish", "81:8080", "-ready", "tcp:8080", "app:1.2"}, "duplicates guest port 8080"},
		{"empty base", "linux", append(slices.Clone(valid), "-base=", "app:1.2"), "-base"},
		{"base with newline", "linux", append(slices.Clone(valid), "-base=alpine\nRUN evil", "app:1.2"), "-base"},
		{"base with space", "linux", append(slices.Clone(valid), "-base=alpine latest", "app:1.2"), "-base"},
		{"empty user", "linux", append(slices.Clone(valid), "-user=", "app:1.2"), "-user"},
		{"user with newline", "linux", append(slices.Clone(valid), "-user=0:0\nRUN evil", "app:1.2"), "-user"},
		{"image with newline", "linux", append(slices.Clone(valid), "app:1.2\nRUN evil"), "IMAGE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseOptions(tc.args, tc.goos, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("parseOptions error = %v, want one that contains %q", err, tc.wantErr)
			}
		})
	}
}

func TestRenderDockerfile(t *testing.T) {
	opts, err := parseOptions([]string{
		"-out", "ctx", "-cpus", "2", "-publish", "80:8080", "-publish", "9090",
		"-ready", "http:8080/healthz", "-restore-arg=--isolate-lan",
		"registry.example/app:1.2",
	}, "linux", io.Discard)
	if err != nil {
		t.Fatalf("parseOptions failed: %v", err)
	}
	got, err := opts.renderDockerfile()
	if err != nil {
		t.Fatalf("renderDockerfile failed: %v", err)
	}
	const want = `# Generated by tools/snapshotimage from registry.example/app:1.2.
# The bundle in /snapshot restores only with this rungvx binary.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --chown=65532:65532 rungvx /usr/local/bin/rungvx
COPY --chown=65532:65532 cache /cache
COPY --chown=65532:65532 snapshot /snapshot
USER 65532:65532
EXPOSE 80/tcp
EXPOSE 9090/tcp
ENTRYPOINT ["/usr/local/bin/rungvx","restore","--pull=never","-cache-dir=/cache","-checkpoint-dir=/snapshot","--cpus=2","-p=0.0.0.0:80:8080","-p=0.0.0.0:9090:9090","--isolate-lan"]
`
	if string(got) != want {
		t.Errorf("renderDockerfile() =\n%s\nwant\n%s", got, want)
	}
}

// serveTCP accepts connections on a loopback listener and passes each one to
// handle. It returns the listener address.
func serveTCP(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(conn)
		}
	}()
	return ln.Addr().String()
}

func TestCheckTCP(t *testing.T) {
	const hold = 100 * time.Millisecond
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	for _, tc := range []struct {
		name    string
		handle  func(net.Conn)
		wantErr bool
	}{
		{
			// rungvx closes a host client this way when no guest listener appears.
			name:    "peer closes at once",
			handle:  func(c net.Conn) { _ = c.Close() },
			wantErr: true,
		},
		{
			name: "peer holds the connection",
			handle: func(c net.Conn) {
				<-release
				_ = c.Close()
			},
		},
		{
			name: "peer sends a greeting",
			handle: func(c net.Conn) {
				_, _ = c.Write([]byte("220 ready\r\n"))
				_ = c.Close()
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkTCP(context.Background(), serveTCP(t, tc.handle), hold)
			if (err != nil) != tc.wantErr {
				t.Errorf("checkTCP error = %v, want an error: %v", err, tc.wantErr)
			}
		})
	}

	t.Run("rejects canceled context during hold", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		addr := serveTCP(t, func(c net.Conn) {
			<-release
			_ = c.Close()
		})
		go func() {
			time.Sleep(25 * time.Millisecond)
			cancel()
		}()
		start := time.Now()
		err := checkTCP(ctx, addr, 2*time.Second)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("checkTCP error = %v, want context.Canceled", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Errorf("checkTCP took %s after cancel, want prompt return", elapsed)
		}
	})

	t.Run("rejects expired deadline during hold", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer cancel()
		addr := serveTCP(t, func(c net.Conn) {
			<-release
			_ = c.Close()
		})
		err := checkTCP(ctx, addr, 2*time.Second)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("checkTCP error = %v, want context.DeadlineExceeded", err)
		}
	})
}

func TestWaitReadyAbortsHangingProbeWhenGuestExits(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	// Register srv.Close before close(release) because t.Cleanup runs LIFO:
	// release must close first so active handler goroutines exit before srv.Close waits.
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	p, err := parseProbe("http:8080/healthz")
	if err != nil {
		t.Fatalf("parseProbe failed: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		<-entered
		close(exited)
	}()

	start := time.Now()
	err = waitReady(context.Background(), []probe{p}, func(int) string { return srv.Listener.Addr().String() }, exited)
	if !errors.Is(err, errGuestExited) {
		t.Fatalf("waitReady error = %v, want errGuestExited", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("waitReady took %s after guest exit, want prompt abort", elapsed)
	}
}

func TestWaitReadyRetriesUntilHTTPSucceeds(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Errorf("request path = %q, want /healthz", r.URL.Path)
		}
		if requests.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)

	p, err := parseProbe("http:8080/healthz")
	if err != nil {
		t.Fatalf("parseProbe failed: %v", err)
	}
	hostAddr := func(guestPort int) string {
		if guestPort != 8080 {
			t.Errorf("hostAddr(%d), want guest port 8080", guestPort)
		}
		return srv.Listener.Addr().String()
	}
	if err := waitReady(context.Background(), []probe{p}, hostAddr, make(chan struct{})); err != nil {
		t.Fatalf("waitReady failed: %v", err)
	}
	if got := requests.Load(); got != 3 {
		t.Errorf("the server saw %d requests, want 3: two refusals and one success", got)
	}
}

func TestWaitReadyFailsWhenGuestExits(t *testing.T) {
	p, err := parseProbe("http:8080")
	if err != nil {
		t.Fatalf("parseProbe failed: %v", err)
	}
	// The listener is closed, so every attempt fails.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	exited := make(chan struct{})
	close(exited)
	err = waitReady(context.Background(), []probe{p}, func(int) string { return addr }, exited)
	if !errors.Is(err, errGuestExited) {
		t.Errorf("waitReady error = %v, want errGuestExited", err)
	}
}

func TestWaitReadyFailsAtDeadline(t *testing.T) {
	p, err := parseProbe("delay:1h")
	if err != nil {
		t.Fatalf("parseProbe failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err = waitReady(ctx, []probe{p}, nil, make(chan struct{}))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waitReady error = %v, want context.DeadlineExceeded", err)
	}
}

// writeELF writes a 64-bit ELF executable that holds one program header of
// type progType and returns its path.
func writeELF(t *testing.T, progType elf.ProgType) string {
	t.Helper()
	hdr := elf.Header64{
		Type:      uint16(elf.ET_EXEC),
		Machine:   uint16(elf.EM_AARCH64),
		Version:   uint32(elf.EV_CURRENT),
		Phoff:     uint64(binary.Size(elf.Header64{})),
		Ehsize:    uint16(binary.Size(elf.Header64{})),
		Phentsize: uint16(binary.Size(elf.Prog64{})),
		Phnum:     1,
	}
	copy(hdr.Ident[:], elf.ELFMAG)
	hdr.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	hdr.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	hdr.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)

	var buf bytes.Buffer
	for _, part := range []any{hdr, elf.Prog64{Type: uint32(progType)}} {
		if err := binary.Write(&buf, binary.LittleEndian, part); err != nil {
			t.Fatalf("encode the ELF image: %v", err)
		}
	}
	path := filepath.Join(t.TempDir(), "rungvx")
	if err := os.WriteFile(path, buf.Bytes(), 0o755); err != nil {
		t.Fatalf("write the ELF image: %v", err)
	}
	return path
}

func TestCheckStaticELF(t *testing.T) {
	if err := checkStaticELF(writeELF(t, elf.PT_LOAD)); err != nil {
		t.Errorf("checkStaticELF(static executable) failed: %v", err)
	}
	if err := checkStaticELF(writeELF(t, elf.PT_INTERP)); !errors.Is(err, errDynamicRungvx) {
		t.Errorf("checkStaticELF(executable with PT_INTERP) = %v, want errDynamicRungvx", err)
	}
	script := filepath.Join(t.TempDir(), "rungvx")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write the script: %v", err)
	}
	if err := checkStaticELF(script); err == nil {
		t.Error("checkStaticELF(shell script) passed, want an error")
	}
}

func TestPrepareOutDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "context")
	if err := prepareOutDir(dir); err != nil {
		t.Fatalf("prepareOutDir(absent directory) failed: %v", err)
	}
	if err := prepareOutDir(dir); err != nil {
		t.Fatalf("prepareOutDir(empty directory) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stale.erofs"), nil, 0o600); err != nil {
		t.Fatalf("write a stale file: %v", err)
	}
	if err := prepareOutDir(dir); err == nil {
		t.Error("prepareOutDir(directory with a stale file) passed, want an error")
	}
}

func TestVerifyBundle(t *testing.T) {
	dir := t.TempDir()
	if err := verifyBundle(dir); err == nil {
		t.Error("verifyBundle(empty directory) passed, want an error")
	}
	for _, name := range bundleFiles {
		data := []byte("x")
		if name == "pages.img" {
			data = nil
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if err := verifyBundle(dir); err != nil {
		t.Errorf("verifyBundle(complete bundle with empty pages.img) failed: %v", err)
	}
	if err := os.Truncate(filepath.Join(dir, "state.img"), 0); err != nil {
		t.Fatalf("truncate state.img: %v", err)
	}
	if err := verifyBundle(dir); err == nil {
		t.Error("verifyBundle(empty state.img) passed, want an error")
	}
}
