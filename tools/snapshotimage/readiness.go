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
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	// warmDialWindow is the net.forward.guest_dial_window of the warm-up boot
	// and the verification restore. A published port keeps a host client open
	// for that time while no guest listener exists, so a short window makes a
	// closed connection a prompt sign of a missing listener.
	warmDialWindow = 250 * time.Millisecond

	// tcpHoldTime is the time that a tcp check keeps its connection open. It
	// exceeds warmDialWindow: a connection that survives it has a guest
	// listener behind it.
	tcpHoldTime = time.Second

	probeInterval    = 50 * time.Millisecond
	httpProbeTimeout = 5 * time.Second
)

type probeKind int

const (
	probeHTTP probeKind = iota
	probeTCP
	probeDelay
)

// probe is one readiness check of the -ready flag.
type probe struct {
	kind probeKind
	spec string
	// port is the guest port of an http or tcp check.
	port int
	// path is the request path of an http check.
	path  string
	delay time.Duration
}

// parseProbe parses http:PORT[/PATH], tcp:PORT, or delay:DURATION.
func parseProbe(spec string) (probe, error) {
	kind, rest, ok := strings.Cut(spec, ":")
	if !ok {
		return probe{}, fmt.Errorf("invalid -ready %q: want http:PORT[/PATH], tcp:PORT, or delay:DURATION", spec)
	}
	p := probe{spec: spec}
	switch kind {
	case "delay":
		d, err := time.ParseDuration(rest)
		if err != nil || d <= 0 {
			return probe{}, fmt.Errorf("invalid -ready %q: want a positive duration such as delay:10s", spec)
		}
		p.kind, p.delay = probeDelay, d
		return p, nil
	case "tcp":
		p.kind = probeTCP
	case "http":
		p.kind = probeHTTP
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			rest, p.path = rest[:i], rest[i:]
		} else {
			p.path = "/"
		}
		if strings.ContainsFunc(p.path, unicode.IsSpace) {
			return probe{}, fmt.Errorf("invalid -ready %q: HTTP path must not contain whitespace", spec)
		}
		if _, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:80"+p.path, nil); err != nil {
			return probe{}, fmt.Errorf("invalid -ready %q: %w", spec, err)
		}
	default:
		return probe{}, fmt.Errorf("invalid -ready %q: unknown check %q", spec, kind)
	}
	port, err := parsePort(rest)
	if err != nil {
		return probe{}, fmt.Errorf("invalid -ready %q: %w", spec, err)
	}
	p.port = port
	return p, nil
}

func parsePort(s string) (int, error) {
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("port %q is not a number from 1 to 65535", s)
	}
	return port, nil
}

// check runs the probe once against addr, the host address of the published
// guest port.
func (p probe) check(ctx context.Context, addr string) error {
	switch p.kind {
	case probeHTTP:
		return checkHTTP(ctx, "http://"+addr+p.path)
	case probeTCP:
		return checkTCP(ctx, addr, tcpHoldTime)
	default:
		return fmt.Errorf("check %s has no single attempt", p.spec)
	}
}

// checkHTTP passes when url answers with a 2xx status. It opens one
// connection per attempt and closes it, so no host client stays connected to
// the guest when the checkpoint starts.
func checkHTTP(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, httpProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if err := resp.Body.Close(); err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("status %s", resp.Status)
	}
	return nil
}

// checkTCP passes when the peer keeps a connection open for hold or sends
// data. A connect alone proves nothing: rungvx accepts on the published host
// port before the guest listens.
func checkTCP(ctx context.Context, addr string, hold time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	// Set the read deadline strictly to hold and let AfterFunc interrupt Read
	// only after ctx is actually canceled or expired, avoiding a race where a
	// clamped netpoll timer wakes Read before ctx.Err() becomes non-nil.
	if err := conn.SetReadDeadline(time.Now().Add(hold)); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetReadDeadline(time.Now())
	})
	defer stop()
	var one [1]byte
	_, err = conn.Read(one[:])
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		return nil
	}
	return fmt.Errorf("no guest listener: %w", err)
}

var errGuestExited = errors.New("rungvx exited before the workload was ready")

// waitReady runs probes in order and returns when all of them pass. hostAddr
// maps a guest port to the host address that publishes it. The wait fails when
// ctx ends or exited closes.
func waitReady(ctx context.Context, probes []probe, hostAddr func(guestPort int) string, exited <-chan struct{}) error {
	probeCtx, cancelProbe := context.WithCancel(ctx)
	defer cancelProbe()
	go func() {
		select {
		case <-exited:
			cancelProbe()
		case <-probeCtx.Done():
		}
	}()

	checkTerminated := func(spec string) error {
		select {
		case <-exited:
			return fmt.Errorf("-ready %s: %w", spec, errGuestExited)
		case <-ctx.Done():
			return fmt.Errorf("-ready %s: %w", spec, ctx.Err())
		default:
			return nil
		}
	}

	for _, p := range probes {
		if err := checkTerminated(p.spec); err != nil {
			return err
		}
		if p.kind == probeDelay {
			if err := sleepUnlessExited(ctx, p.delay, exited); err != nil {
				return fmt.Errorf("-ready %s: %w", p.spec, err)
			}
			continue
		}
		addr := hostAddr(p.port)
		for {
			if err := checkTerminated(p.spec); err != nil {
				return err
			}
			lastErr := p.check(probeCtx, addr)
			if lastErr == nil {
				if err := checkTerminated(p.spec); err != nil {
					return err
				}
				break
			}
			if err := checkTerminated(p.spec); err != nil {
				return fmt.Errorf("%w (last attempt: %v)", err, lastErr)
			}
			if err := sleepUnlessExited(ctx, probeInterval, exited); err != nil {
				return fmt.Errorf("-ready %s: %w (last attempt: %v)", p.spec, err, lastErr)
			}
		}
	}
	return nil
}

func sleepUnlessExited(ctx context.Context, d time.Duration, exited <-chan struct{}) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-exited:
		return errGuestExited
	case <-ctx.Done():
		return ctx.Err()
	}
}
