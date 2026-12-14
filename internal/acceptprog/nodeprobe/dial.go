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

//go:build linux

package main

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

// The outcomes of a dial, which are also the values of WANT in
// "nodeprobe dial WANT HOST:PORT".
const (
	dialRefused = "refused"
	dialDropped = "dropped"
)

// dialWait bounds the connect of the dial check. A refusal returns at once, so
// the bound only sets how long the check watches a silent drop.
const dialWait = 3 * time.Second

// dialChecks connects to addr and compares the outcome with want. The outcome
// "refused" is ECONNREFUSED in less than half of dialWait. The outcome
// "dropped" is a connect that neither completes nor fails within dialWait, which
// is how a guest sees a SYN that the NAT drops. The check prints the outcome.
func dialChecks(want, addr string) []check {
	return []check{{"dial", func() error {
		start := time.Now()
		c, err := net.DialTimeout("tcp", addr, dialWait)
		took := time.Since(start)
		got := "connected"
		var netErr net.Error
		switch {
		case err == nil:
			_ = c.Close()
		case errors.Is(err, syscall.ECONNREFUSED):
			got = dialRefused
			if took >= dialWait/2 {
				got = dialRefused + " late"
			}
		case errors.As(err, &netErr) && netErr.Timeout():
			got = dialDropped
		default:
			got = err.Error()
		}
		fmt.Printf("DIAL %s %s after %d ms\n", addr, got, took.Milliseconds())
		if got != want {
			return fmt.Errorf("%s was %s after %v, want %s", addr, got, took.Round(time.Millisecond), want)
		}
		return nil
	}}}
}
