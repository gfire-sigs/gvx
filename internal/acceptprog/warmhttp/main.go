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

// Command warmhttp is a guest HTTP server for the tests of pre-warmed
// snapshot images. It draws a random boot ID once at start and reports it on
// every response, so a client can tell a restored process from a restarted
// one. The -warmup delay stands in for the slow start of a heavy workload.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

// status is the JSON body of the root path.
type status struct {
	BootID   string `json:"boot_id"`
	PID      int    `json:"pid"`
	Requests uint64 `json:"requests"`
}

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	warmup := flag.Duration("warmup", 0, "delay before the listener opens")
	flag.Parse()

	if err := serve(*addr, *warmup); err != nil {
		fmt.Fprintln(os.Stderr, "warmhttp:", err)
		os.Exit(1)
	}
}

func serve(addr string, warmup time.Duration) error {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Errorf("draw boot ID: %w", err)
	}
	bootID := hex.EncodeToString(raw[:])
	time.Sleep(warmup)

	var requests atomic.Uint64
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(status{
			BootID:   bootID,
			PID:      os.Getpid(),
			Requests: requests.Add(1),
		})
	})

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}
	fmt.Printf("LISTENING boot_id=%s addr=%s\n", bootID, ln.Addr())
	return http.Serve(ln, mux)
}
