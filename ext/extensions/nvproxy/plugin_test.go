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

package nvproxy

import (
	"errors"
	"flag"
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx"
)

func applyArgs(t *testing.T, env map[string]string, args ...string) (*gvx.Config, error) {
	t.Helper()
	p := NewCLIPlugin()
	p.getenv = func(k string) string { return env[k] }
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	p.RegisterFlags(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	cfg := &gvx.Config{}
	return cfg, p.ApplyConfig(cfg)
}

func TestCLIPluginOptIn(t *testing.T) {
	cfg, err := applyArgs(t, map[string]string{EnvDriverVersion: "570.195.03"})
	if err != nil || len(cfg.Extensions) != 0 {
		t.Fatalf("no --gpus: extensions %v, err %v; want none", cfg.Extensions, err)
	}
	for _, args := range [][]string{{"--gpu-driver-version=570.195.03"}, {"--gpu-caps=all"}} {
		if _, err := applyArgs(t, nil, args...); !errors.Is(err, gvx.ErrInvalidConfig) {
			t.Errorf("%v without --gpus: err %v, want ErrInvalidConfig", args, err)
		}
	}
	if _, err := applyArgs(t, nil, "--gpus=0"); !errors.Is(err, gvx.ErrInvalidConfig) {
		t.Errorf("--gpus=0: err %v, want ErrInvalidConfig", err)
	}
}

func TestCLIPluginDriverVersion(t *testing.T) {
	env := map[string]string{EnvDriverVersion: "570.124.06"}
	for _, tc := range []struct {
		name string
		env  map[string]string
		args []string
		want string
	}{
		{"none", nil, []string{"--gpus=all"}, ""},
		{"env", env, []string{"--gpus=all"}, "570.124.06"},
		{"flag wins", env, []string{"--gpus=all", "--gpu-driver-version=570.195.03"}, "570.195.03"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := applyArgs(t, tc.env, tc.args...)
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg.Extensions) != 1 {
				t.Fatalf("extensions = %v, want one", cfg.Extensions)
			}
			opts := cfg.Extensions[0].(*Extension).Options()
			if opts.DriverVersion != tc.want || opts.Caps != defaultCaps {
				t.Fatalf("options = %+v, want driver %q caps %q", opts, tc.want, defaultCaps)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	e := NewExtension(Options{})
	if err := e.Validate(gvx.ValidationEnv{GOOS: "linux", HasCheckpoint: true}); !errors.Is(err, gvx.ErrCheckpointExtensionUnsupported) {
		t.Errorf("checkpoint: err %v", err)
	}
	if err := e.Validate(gvx.ValidationEnv{GOOS: "linux", IsRestore: true}); !errors.Is(err, gvx.ErrCheckpointExtensionUnsupported) {
		t.Errorf("restore: err %v", err)
	}
	if err := NewExtension(Options{Caps: "bogus"}).Validate(gvx.ValidationEnv{GOOS: "linux"}); !errors.Is(err, gvx.ErrInvalidConfig) {
		t.Errorf("bad caps: err %v, want ErrInvalidConfig", err)
	}
	if err := NewExtension(Options{DriverVersion: "garbage"}).Validate(gvx.ValidationEnv{GOOS: "linux"}); !errors.Is(err, gvx.ErrInvalidConfig) {
		t.Errorf("bad driver version: err %v, want ErrInvalidConfig", err)
	}
	if err := e.Validate(gvx.ValidationEnv{GOOS: "darwin"}); !errors.Is(err, gvx.ErrPlatformUnavailable) {
		t.Errorf("darwin: err %v", err)
	}
	err := e.Validate(gvx.ValidationEnv{GOOS: "linux"})
	if hostSupported && err != nil {
		t.Errorf("linux nvproxy build: err %v", err)
	}
	if !hostSupported && !errors.Is(err, gvx.ErrPlatformUnavailable) {
		t.Errorf("build without nvproxy: err %v", err)
	}
}

func TestCLIPluginCaps(t *testing.T) {
	cfg, err := applyArgs(t, nil, "--gpus=all", "--gpu-caps=compute,utility,graphics")
	if err != nil || len(cfg.Extensions) != 1 {
		t.Fatalf("graphics: extensions %v, err %v", cfg.Extensions, err)
	}
	for _, bad := range []string{"bogus", "display", "compat32", "all,display", "fabric-imex-mgmt", ","} {
		if _, err := applyArgs(t, nil, "--gpus=all", "--gpu-caps="+bad); !errors.Is(err, gvx.ErrInvalidConfig) {
			t.Errorf("--gpu-caps=%s: err %v, want ErrInvalidConfig", bad, err)
		}
	}
}

func TestLockdownRequirements(t *testing.T) {
	caps, err := parseCaps(defaultCaps)
	if err != nil {
		t.Fatal(err)
	}
	got := lockdownRequirements([]uint32{0, 3}, false, caps)
	wantDevices := []string{"/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia0", "/dev/nvidia3"}
	if !slices.Equal(got.HostDevices, wantDevices) {
		t.Errorf("HostDevices = %q, want %q", got.HostDevices, wantDevices)
	}
	if want := []string{"nvproxy:compute,utility"}; !slices.Equal(got.DeviceFilters, want) {
		t.Errorf("DeviceFilters = %q, want %q", got.DeviceFilters, want)
	}
	if len(got.RecvMsgFDs) != 0 {
		t.Errorf("RecvMsgFDs = %v, want none", got.RecvMsgFDs)
	}

	caps, err = parseCaps("all,profiling")
	if err != nil {
		t.Fatal(err)
	}
	got = lockdownRequirements([]uint32{1}, true, caps)
	if !slices.Contains(got.HostDevices, "/dev/nvidia-uvm-tools") {
		t.Errorf("profiling: HostDevices %q lacks nvidia-uvm-tools", got.HostDevices)
	}
	if want := "nvproxy:" + caps.String(); got.DeviceFilters[0] != want {
		t.Errorf("DeviceFilters = %q, want %q", got.DeviceFilters, want)
	}
}

func TestCLIPluginAllowLandlockV4(t *testing.T) {
	cfg, err := applyArgs(t, map[string]string{EnvAllowLandlockV4: "1"})
	if err != nil || cfg.DeviceLandlockV4 {
		t.Fatalf("no --gpus: DeviceLandlockV4=%t err=%v, want unset", cfg.DeviceLandlockV4, err)
	}
	if cfg, err := applyArgs(t, map[string]string{EnvAllowLandlockV4: "yes"}); err != nil || cfg.DeviceLandlockV4 {
		t.Fatalf("no --gpus with invalid %s: DeviceLandlockV4=%t err=%v, want ignored", EnvAllowLandlockV4, cfg.DeviceLandlockV4, err)
	}
	for _, tc := range []struct {
		val  string
		want bool
	}{{"", false}, {"0", false}, {"false", false}, {"1", true}, {"true", true}, {"TRUE", true}} {
		cfg, err := applyArgs(t, map[string]string{EnvAllowLandlockV4: tc.val}, "--gpus=all")
		if err != nil || cfg.DeviceLandlockV4 != tc.want {
			t.Errorf("%s=%q: DeviceLandlockV4=%t err=%v, want %t", EnvAllowLandlockV4, tc.val, cfg.DeviceLandlockV4, err, tc.want)
		}
	}
	if _, err := applyArgs(t, map[string]string{EnvAllowLandlockV4: "yes"}, "--gpus=all"); !errors.Is(err, gvx.ErrInvalidConfig) {
		t.Errorf("%s=yes: err %v, want ErrInvalidConfig", EnvAllowLandlockV4, err)
	}
}
