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

package proc

import (
	"bytes"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/blockdev"
)

// ndAddLoop0 adds the named disk loop0 with the device number 7:0 and the
// capacity function sectors.
func ndAddLoop0(t *testing.T, r *blockdev.Registry, sectors func() uint64) {
	t.Helper()
	if _, err := r.AddNamed(blockdev.NamedOptions{Name: "loop0", Major: 7, Minor: 0, Sectors: sectors}); err != nil {
		t.Fatalf("AddNamed: %v", err)
	}
}

func TestNamedDiskOfZeroCapacityIsOmittedFromPartitions(t *testing.T) {
	var r blockdev.Registry
	testDisk(t, &r, 2048)
	ndAddLoop0(t, &r, func() uint64 { return 0 })

	var buf bytes.Buffer
	writePartitions(&buf, r.Devices())
	want := "major minor  #blocks  name\n\n" +
		" 254        0       1024 vda\n"
	if got := buf.String(); got != want {
		t.Errorf("partitions =\n%q\nwant\n%q", got, want)
	}
}

func TestNamedDiskOfZeroCapacityIsListedInDiskstats(t *testing.T) {
	var r blockdev.Registry
	ndAddLoop0(t, &r, func() uint64 { return 0 })

	var buf bytes.Buffer
	writeDiskstats(&buf, r.Devices())
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("diskstats has %d lines, want 1: %q", len(lines), buf.String())
	}
	fields := strings.Fields(lines[0])
	if len(fields) != 20 || fields[0] != "7" || fields[1] != "0" || fields[2] != "loop0" {
		t.Errorf("diskstats line = %q, want 20 columns of loop0 with numbers 7 and 0", lines[0])
	}
}

func TestNamedDiskWithCapacityIsListedInPartitionsAndDiskstats(t *testing.T) {
	var r blockdev.Registry
	ndAddLoop0(t, &r, func() uint64 { return 2048 })

	var buf bytes.Buffer
	writePartitions(&buf, r.Devices())
	want := "major minor  #blocks  name\n\n" +
		"   7        0       1024 loop0\n"
	if got := buf.String(); got != want {
		t.Errorf("partitions =\n%q\nwant\n%q", got, want)
	}

	buf.Reset()
	writeDiskstats(&buf, r.Devices())
	if n := len(strings.Fields(buf.String())); n != 20 {
		t.Errorf("diskstats %q has %d columns, want 20", buf.String(), n)
	}
}

func TestNamedDiskCapacityChangeAppearsInPartitions(t *testing.T) {
	var r blockdev.Registry
	sectors := uint64(0)
	ndAddLoop0(t, &r, func() uint64 { return sectors })

	var buf bytes.Buffer
	writePartitions(&buf, r.Devices())
	if strings.Contains(buf.String(), "loop0") {
		t.Fatalf("partitions lists loop0 with capacity 0: %q", buf.String())
	}

	sectors = 2048
	buf.Reset()
	writePartitions(&buf, r.Devices())
	if !strings.Contains(buf.String(), "       1024 loop0\n") {
		t.Errorf("partitions after the capacity change = %q, want loop0 with 1024 blocks", buf.String())
	}
}

func TestNamedDiskVirtioDiskOfZeroCapacityStaysInPartitions(t *testing.T) {
	var r blockdev.Registry
	testDisk(t, &r, 0)

	var buf bytes.Buffer
	writePartitions(&buf, r.Devices())
	want := "major minor  #blocks  name\n\n" +
		" 254        0          0 vda\n"
	if got := buf.String(); got != want {
		t.Errorf("partitions =\n%q\nwant\n%q", got, want)
	}
}
