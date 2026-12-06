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

package rungvx

import (
	"encoding/json"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/oci"
)

func TestInspectOutputVolumes(t *testing.T) {
	withVol := newInspectOutput(oci.Image{
		ID:           "sha256:aaa",
		Architecture: "arm64",
		OS:           "linux",
		Config: oci.RuntimeConfig{
			Volumes: map[string]struct{}{"/var/lib/docker": {}},
		},
	}, nil)
	raw, err := json.Marshal(withVol)
	if err != nil {
		t.Fatalf("json.Marshal(withVol): %v", err)
	}
	if !strings.Contains(string(raw), `"/var/lib/docker"`) {
		t.Fatalf("inspect JSON missing Config.Volumes: %s", raw)
	}

	withoutVol := newInspectOutput(oci.Image{
		ID:           "sha256:bbb",
		Architecture: "arm64",
		OS:           "linux",
	}, nil)
	rawEmpty, err := json.Marshal(withoutVol)
	if err != nil {
		t.Fatalf("json.Marshal(withoutVol): %v", err)
	}
	if strings.Contains(string(rawEmpty), `"Volumes"`) {
		t.Fatalf("inspect JSON included empty Volumes key: %s", rawEmpty)
	}
}
