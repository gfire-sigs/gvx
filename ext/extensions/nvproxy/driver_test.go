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
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy/nvconf"
)

func versions(t *testing.T, names ...string) []nvconf.DriverVersion {
	t.Helper()
	var out []nvconf.DriverVersion
	for _, n := range names {
		v, err := nvconf.DriverVersionFrom(n)
		if err != nil {
			t.Fatalf("DriverVersionFrom(%q): %v", n, err)
		}
		out = append(out, v)
	}
	return out
}

func TestResolveDriverVersion(t *testing.T) {
	supported := versions(t, "550.127.05", "570.124.06", "570.195.03", "575.57.08")
	for _, tc := range []struct {
		name, host, override string
		want                 string
		wantErr              []string
		unsupported          bool
	}{
		{name: "supported host", host: "570.195.03", want: "570.195.03"},
		{name: "newer patch on branch", host: "570.211.01", unsupported: true,
			wantErr: []string{"570.211.01", "branch 570 is 570.195.03", "--gpu-driver-version=570.195.03", EnvDriverVersion + "=570.195.03"}},
		{name: "between releases", host: "570.150.01", unsupported: true,
			wantErr: []string{"branch 570 is 570.124.06"}},
		{name: "older than branch", host: "575.10.01", unsupported: true,
			wantErr: []string{"branch 575 is 575.57.08"}},
		{name: "unknown branch", host: "580.65.06", unsupported: true,
			wantErr: []string{"no supported release on branch 580", "latest supported is 575.57.08"}},
		{name: "override", host: "570.211.01", override: "570.195.03", want: "570.195.03"},
		{name: "override wins over supported host", host: "550.127.05", override: "570.124.06", want: "570.124.06"},
		{name: "override unsupported", host: "570.211.01", override: "570.211.01",
			wantErr: []string{"570.211.01 is not supported", "supported on branch 570: 570.124.06, 570.195.03"}},
		{name: "override bad", host: "570.211.01", override: "x", wantErr: []string{"driver version \"x\""}},
		{name: "host bad", host: "garbage", wantErr: []string{"host driver version \"garbage\""}},
		{name: "two-part version", host: "570.124", unsupported: true,
			wantErr: []string{"570.124", "branch 570 is 570.124.06"}},
		{name: "empty host", host: "", wantErr: []string{"host driver version \"\""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveDriverVersion(tc.host, tc.override, supported)
			if len(tc.wantErr) == 0 {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				if got.String() != versions(t, tc.want)[0].String() {
					t.Fatalf("got %s, want %s", got, tc.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("got %s, want error", got)
			}
			if errors.Is(err, ErrUnsupportedDriver) != tc.unsupported {
				t.Errorf("errors.Is(ErrUnsupportedDriver) = %v, want %v", !tc.unsupported, tc.unsupported)
			}
			for _, w := range tc.wantErr {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
		})
	}
}
