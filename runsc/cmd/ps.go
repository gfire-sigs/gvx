//go:build linux

// Copyright 2018 The gVisor Authors.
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

package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/google/subcommands"
	specs "github.com/opencontainers/runtime-spec/specs-go"

	"z.gfire.dev/gvx/runsc/cmd/util"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/container"
	"z.gfire.dev/gvx/runsc/flag"
)

// PS implements subcommands.Command for the "ps" command.
type PS struct {
	containerLoader
	format string
}

// Name implements subcommands.Command.Name.
func (*PS) Name() string {
	return "ps"
}

// Synopsis implements subcommands.Command.Synopsis.
func (*PS) Synopsis() string {
	return "ps displays the sandbox process that runs a container"
}

// Usage implements subcommands.Command.Usage.
func (*PS) Usage() string {
	return "<container-id> [ps options]"
}

// SetFlags implements subcommands.Command.SetFlags.
func (ps *PS) SetFlags(f *flag.FlagSet) {
	f.StringVar(&ps.format, "format", "table", "output format. Select one of: table or json (default: table)")
}

// FetchSpec implements util.SubCommand.FetchSpec.
func (ps *PS) FetchSpec(conf *config.Config, f *flag.FlagSet) (string, *specs.Spec, error) {
	c, err := ps.loadContainer(conf, f, container.LoadOpts{SkipCheck: true, ReadOnly: true})
	if err != nil {
		return "", nil, fmt.Errorf("loading container: %w", err)
	}
	return c.ID, c.Spec, nil
}

// Execute implements subcommands.Command.Execute.
func (ps *PS) Execute(ctx context.Context, f *flag.FlagSet, args ...any) subcommands.ExitStatus {
	if f.NArg() != 1 {
		f.Usage()
		return subcommands.ExitUsageError
	}

	conf := args[0].(*config.Config)

	c, err := ps.loadContainer(conf, f, container.LoadOpts{SkipCheck: true, ReadOnly: true})
	if err != nil {
		util.Fatalf("loading container: %v", err)
	}
	// Programs written for `runc`, such as the `runc` shim of `containerd`,
	// interpret the PIDs that this command returns as host PIDs.
	// Thus, all formats print **host** PIDs only.
	pids, err := c.HostPIDs()
	if err != nil {
		util.Fatalf("getting host PIDs for container: %v", err)
	}

	switch ps.format {
	case "table":
		tw := tabwriter.NewWriter(os.Stdout, 10, 1, 3, ' ', 0)
		fmt.Fprintln(tw, "PID\tSANDBOX")
		for _, pid := range pids {
			fmt.Fprintf(tw, "%d\t%s\n", pid, c.Sandbox.ID)
		}
		_ = tw.Flush()
		// Hint for humans. Stdout must remain parsable, so this goes to stderr.
		fmt.Fprintln(os.Stderr, "Note: this is the sandbox process that runs the container. `runsc debug --ps` lists the processes inside the container.")
	case "json":
		o, err := json.Marshal(pids)
		if err != nil {
			util.Fatalf("generating JSON: %v", err)
		}
		fmt.Println(string(o))
	default:
		util.Fatalf("unsupported format: %s", ps.format)
	}

	return subcommands.ExitSuccess
}
