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

// Command snapshotimage builds the Docker build context of a pre-warmed
// snapshot image. It boots an OCI image with rungvx, waits until the workload
// is ready, and saves a checkpoint. The output directory holds the rungvx
// binary, the EROFS layer cache, the checkpoint bundle, and a Dockerfile whose
// entrypoint restores the bundle.
//
// The command drives the rungvx binary as a separate process and imports no
// runtime package, so the image runs the exact binary that saved the snapshot.
// See docs/recipes/snapshot-image.md for the procedure and the restore limits.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"syscall"
	"time"
	"unicode"
)

const usageText = `usage: snapshotimage [flags] IMAGE [COMMAND [ARG...]]

Boot IMAGE with rungvx, wait for the -ready checks, save a checkpoint, and
write a Docker build context to the -out directory.

`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// run parses args, builds the snapshot context, and returns the exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	opts, err := parseOptions(args, runtime.GOOS, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "snapshotimage: %v\n", err)
		return 2
	}
	b := builder{opts: opts, log: stderr, guestOutput: stderr}
	if err := b.build(ctx); err != nil {
		_, _ = fmt.Fprintf(stderr, "snapshotimage: %v\n", err)
		return 1
	}
	if !opts.dockerfile {
		_, _ = fmt.Fprintf(stdout, "snapshot directory: %s\n", opts.outDir)
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "build context: %s\nnext: docker build -t <name> %s\n", opts.outDir, opts.outDir)
	return 0
}

// options holds the validated command line.
type options struct {
	// rungvx is the binary that boots, saves, and restores the guest. The
	// build context embeds a copy of it.
	rungvx string
	// image is an OCI image reference or archive path.
	image string
	// command replaces the command of the image when it is not empty.
	command []string
	outDir  string
	publish []publishedPort
	ready   []probe
	// readyTimeout bounds each readiness wait: the one of the warm-up boot and
	// the one of the verification restore.
	readyTimeout time.Duration
	cpus         string
	runArgs      []string
	restoreArgs  []string
	base         string
	user         string
	dockerfile   bool
	verify       bool
}

// listFlag collects the values of a repeatable flag.
type listFlag []string

func (l *listFlag) String() string { return fmt.Sprint([]string(*l)) }

func (l *listFlag) Set(v string) error {
	*l = append(*l, v)
	return nil
}

// parseOptions converts args into options. goos is the host OS, which decides
// whether a Dockerfile makes sense. It returns flag.ErrHelp for -h.
func parseOptions(args []string, goos string, stderr io.Writer) (options, error) {
	fs := flag.NewFlagSet("snapshotimage", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprint(stderr, usageText)
		fs.PrintDefaults()
	}

	var opts options
	var publish, ready, runArgs, restoreArgs listFlag
	fs.StringVar(&opts.rungvx, "rungvx", "rungvx", "rungvx binary to run and to copy into the build context")
	fs.StringVar(&opts.outDir, "out", "", "output `DIR`; it must be absent or empty")
	fs.Var(&publish, "publish", "guest TCP port to publish in the image: [CONTAINER_PORT:]GUEST_PORT (repeatable)")
	fs.Var(&ready, "ready", "readiness check, run in order: http:PORT[/PATH], tcp:PORT, or delay:DURATION (repeatable)")
	fs.DurationVar(&opts.readyTimeout, "ready-timeout", 2*time.Minute, "time limit of each readiness wait")
	fs.StringVar(&opts.cpus, "cpus", "1", "guest CPU count, fixed for the warm-up boot and every restore")
	fs.Var(&runArgs, "run-arg", "extra `FLAG` of rungvx run for the warm-up boot (repeatable)")
	fs.Var(&restoreArgs, "restore-arg", "extra `FLAG` of rungvx restore, also written to the entrypoint (repeatable)")
	fs.StringVar(&opts.base, "base", defaultBaseImage, "base image of the Dockerfile")
	fs.StringVar(&opts.user, "user", defaultImageUser, "UID:GID that owns the image files and runs rungvx")
	fs.BoolVar(&opts.dockerfile, "dockerfile", true, "copy rungvx and write a Dockerfile; false keeps only the cache and the bundle")
	fs.BoolVar(&opts.verify, "verify", true, "restore the saved bundle once and repeat the readiness checks")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}

	if fs.NArg() == 0 {
		return options{}, errors.New("specify the IMAGE to snapshot")
	}
	opts.image = fs.Arg(0)
	opts.command = fs.Args()[1:]
	opts.runArgs = runArgs
	opts.restoreArgs = restoreArgs
	if opts.outDir == "" {
		return options{}, errors.New("specify the output directory with -out")
	}
	if opts.readyTimeout <= 0 {
		return options{}, errors.New("-ready-timeout must be positive")
	}
	if cpus, err := strconv.ParseFloat(opts.cpus, 64); err != nil || math.IsNaN(cpus) || math.IsInf(cpus, 0) || cpus <= 0 {
		return options{}, fmt.Errorf("-cpus %q must be a positive number", opts.cpus)
	}
	if err := validateNoControlChars("IMAGE", opts.image); err != nil {
		return options{}, err
	}
	if err := validateDockerfileToken("-base", opts.base); err != nil {
		return options{}, err
	}
	if err := validateDockerfileToken("-user", opts.user); err != nil {
		return options{}, err
	}
	if opts.dockerfile && goos != "linux" {
		return options{}, fmt.Errorf("a snapshot image restores only on a linux host, and this host runs %s: run the builder on Linux, or pass -dockerfile=false to keep a local snapshot directory", goos)
	}

	seenContainer := make(map[int]bool, len(publish))
	seenGuest := make(map[int]bool, len(publish))
	for _, spec := range publish {
		p, err := parsePublishedPort(spec)
		if err != nil {
			return options{}, err
		}
		if seenContainer[p.container] {
			return options{}, fmt.Errorf("-publish %q duplicates container port %d", spec, p.container)
		}
		if seenGuest[p.guest] {
			return options{}, fmt.Errorf("-publish %q duplicates guest port %d", spec, p.guest)
		}
		seenContainer[p.container] = true
		seenGuest[p.guest] = true
		opts.publish = append(opts.publish, p)
	}
	if len(ready) == 0 {
		return options{}, errors.New("specify at least one -ready check, such as -ready http:8080/healthz")
	}
	for _, spec := range ready {
		p, err := parseProbe(spec)
		if err != nil {
			return options{}, err
		}
		if p.kind != probeDelay && !isPublished(opts.publish, p.port) {
			return options{}, fmt.Errorf("-ready %s checks guest port %d, which no -publish flag names", spec, p.port)
		}
		opts.ready = append(opts.ready, p)
	}
	return opts, nil
}

func validateNoControlChars(name, value string) error {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s %q must not contain control characters", name, value)
		}
	}
	return nil
}

func validateDockerfileToken(flagName, value string) error {
	if value == "" {
		return fmt.Errorf("%s must not be empty", flagName)
	}
	if err := validateNoControlChars(flagName, value); err != nil {
		return err
	}
	for _, r := range value {
		if unicode.IsSpace(r) {
			return fmt.Errorf("%s %q must not contain whitespace", flagName, value)
		}
	}
	return nil
}
