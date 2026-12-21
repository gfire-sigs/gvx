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
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/ironpark/ggui/wdfx"
	"github.com/ironpark/ggwd"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

// run starts the viewer with the command line arguments args and returns the exit
// code. Each error goes to stderr in one line that starts with "gvx-viewer: ".
func run(args []string, stderr io.Writer) int {
	cfg, err := parseFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "gvx-viewer: %v\n", err)
		return 2
	}
	s, err := dial(cfg.addr)
	if err != nil {
		fmt.Fprintf(stderr, "gvx-viewer: %v\n", err)
		return 1
	}
	defer s.close()

	a := &app{cfg: cfg, s: s, host: ggwdHost{}}
	if err := wdfx.Run(a, &ggwd.RunOptions{}, nil); err != nil {
		fmt.Fprintf(stderr, "gvx-viewer: %v\n", err)
		return 1
	}
	code, line := exitStatus(a.end())
	if line != "" {
		fmt.Fprintf(stderr, "gvx-viewer: %s\n", line)
	}
	return code
}
