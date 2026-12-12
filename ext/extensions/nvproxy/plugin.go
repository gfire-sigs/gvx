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

// Package nvproxy passes host NVIDIA GPUs to the guest through the vendored
// gVisor nvproxy device proxy. GPU access is opt-in per run with --gpus; a
// run without it opens no host device and adds no lockdown grant.
package nvproxy

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy/nvconf"
)

// defaultCaps are the driver capabilities exposed when Options.Caps is
// empty, as with NVIDIA_DRIVER_CAPABILITIES unset in nvidia-container-toolkit.
const defaultCaps = "compute,utility"

// Options configures the nvproxy extension.
type Options struct {
	// DriverVersion, when set, names the supported nvproxy driver version to
	// use instead of the host's. Empty requires a supported host driver.
	DriverVersion string
	// Caps is the comma-separated NVIDIA driver capability list, as in
	// NVIDIA_DRIVER_CAPABILITIES. Empty means "compute,utility".
	Caps string
}

// Extension implements gvx.Extension for host NVIDIA GPUs.
type Extension struct {
	opts Options
}

// NewExtension returns an nvproxy extension with opts.
func NewExtension(opts Options) *Extension {
	opts.DriverVersion = strings.TrimSpace(opts.DriverVersion)
	opts.Caps = strings.TrimSpace(opts.Caps)
	if opts.Caps == "" {
		opts.Caps = defaultCaps
	}
	return &Extension{opts: opts}
}

// Name implements gvx.Extension.Name.
func (*Extension) Name() string { return "nvproxy" }

// Options returns a copy of the configured options.
func (e *Extension) Options() Options { return e.opts }

// Validate implements gvx.Extension.Validate.
func (e *Extension) Validate(env gvx.ValidationEnv) error {
	if env.HasCheckpoint || env.IsRestore {
		return gvx.ErrCheckpointExtensionUnsupported
	}
	if _, err := parseCaps(e.opts.Caps); err != nil {
		return err
	}
	if e.opts.DriverVersion != "" {
		if _, err := nvconf.DriverVersionFrom(e.opts.DriverVersion); err != nil {
			return fmt.Errorf("%w: driver version %q: %v", gvx.ErrInvalidConfig, e.opts.DriverVersion, err)
		}
	}
	if env.GOOS != "linux" || !hostSupported {
		return fmt.Errorf("%w: NVIDIA GPUs need a Linux build with -tags nvproxy", gvx.ErrPlatformUnavailable)
	}
	return nil
}

// OpenPreLockdown implements gvx.Extension.OpenPreLockdown.
func (e *Extension) OpenPreLockdown(ctx context.Context, env gvx.PreLockdownEnv) (gvx.BoundExtension, error) {
	return openHost(ctx, e.opts, env)
}

// CLIPlugin adds --gpus, --gpu-driver-version and --gpu-caps to rungvx.
type CLIPlugin struct {
	gpus          string
	driverVersion string
	caps          string
	getenv        func(string) string
}

// NewCLIPlugin returns the rungvx plugin for NVIDIA GPUs.
func NewCLIPlugin() *CLIPlugin { return &CLIPlugin{getenv: os.Getenv} }

// Name implements rungvx.CLIPlugin.Name.
func (*CLIPlugin) Name() string { return "nvproxy" }

// BuildSummary implements rungvx.CLIPlugin.BuildSummary.
func (*CLIPlugin) BuildSummary() string {
	if hostSupported {
		return "devices=nvidia"
	}
	return "devices=none (needs linux and -tags nvproxy)"
}

// RegisterFlags implements rungvx.CLIPlugin.RegisterFlags.
func (p *CLIPlugin) RegisterFlags(fs *flag.FlagSet) {
	fs.StringVar(&p.gpus, "gpus", "", "Pass host NVIDIA GPUs to the guest (all)")
	fs.StringVar(&p.driverVersion, "gpu-driver-version", "", "Supported nvproxy driver version to use for an unsupported host driver (default $"+EnvDriverVersion+")")
	fs.StringVar(&p.caps, "gpu-caps", "", "NVIDIA driver capabilities exposed to the guest (default "+defaultCaps+")")
}

// ApplyConfig implements rungvx.CLIPlugin.ApplyConfig.
func (p *CLIPlugin) ApplyConfig(cfg *gvx.Config) error {
	gpus := strings.TrimSpace(p.gpus)
	driverVersion := strings.TrimSpace(p.driverVersion)
	caps := strings.TrimSpace(p.caps)
	if gpus == "" {
		if driverVersion != "" || caps != "" {
			return fmt.Errorf("%w: --gpu-driver-version and --gpu-caps need --gpus", gvx.ErrInvalidConfig)
		}
		return nil
	}
	if gpus != "all" {
		return fmt.Errorf("%w: --gpus=%q: only \"all\" is supported", gvx.ErrInvalidConfig, gpus)
	}
	if caps != "" {
		if _, err := parseCaps(caps); err != nil {
			return err
		}
	}
	version := driverVersion
	if version == "" && p.getenv != nil {
		version = strings.TrimSpace(p.getenv(EnvDriverVersion))
	}
	if p.getenv != nil {
		switch strings.ToLower(strings.TrimSpace(p.getenv(EnvAllowLandlockV4))) {
		case "", "0", "false":
		case "1", "true":
			cfg.DeviceLandlockV4 = true
		default:
			return fmt.Errorf("%w: %s=%q: want 1 or true", gvx.ErrInvalidConfig, EnvAllowLandlockV4, p.getenv(EnvAllowLandlockV4))
		}
	}
	cfg.Extensions = append(cfg.Extensions, NewExtension(Options{DriverVersion: version, Caps: caps}))
	return nil
}

func marshal(v any) (json.RawMessage, error) { return json.Marshal(v) }
