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

package linux

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// TestOffTaskSetupResults verifies the setup CQE accounting of the off-task
// matrix. Each setup SQE needs exactly one terminal CQE. A repeated
// user_data must not stand in for a missing one, and a CQE with
// IORING_CQE_F_MORE is not terminal.
func TestOffTaskSetupResults(t *testing.T) {
	cqe := func(i uint64, res int32, flags uint32) linux.IOUringCqe {
		return linux.IOUringCqe{UserData: offTaskSetupUD + i, Res: res, Flags: flags}
	}
	t.Run("all", func(t *testing.T) {
		s := newSetupResults(2)
		for _, c := range []linux.IOUringCqe{cqe(1, 7, 0), cqe(0, 5, 0)} {
			if err := s.record(c); err != nil {
				t.Fatal(err)
			}
		}
		if !s.complete() || s.res[0] != 5 || s.res[1] != 7 {
			t.Fatalf("complete=%t res=%v, want true [5 7]", s.complete(), s.res)
		}
	})
	t.Run("duplicate", func(t *testing.T) {
		s := newSetupResults(2)
		if err := s.record(cqe(0, 5, 0)); err != nil {
			t.Fatal(err)
		}
		if err := s.record(cqe(0, 6, 0)); err == nil {
			t.Fatal("second CQE for setup SQE 0 accepted")
		}
		if s.complete() {
			t.Fatal("setup complete without a CQE for SQE 1")
		}
	})
	t.Run("more", func(t *testing.T) {
		s := newSetupResults(1)
		if err := s.record(cqe(0, 5, linux.IORING_CQE_F_MORE)); err == nil {
			t.Fatal("CQE with IORING_CQE_F_MORE accepted")
		}
		if s.complete() {
			t.Fatal("setup complete after a non-terminal CQE")
		}
	})
	t.Run("foreign", func(t *testing.T) {
		s := newSetupResults(1)
		for _, c := range []linux.IOUringCqe{cqe(1, 0, 0), {UserData: 3}} {
			if err := s.record(c); err == nil {
				t.Fatalf("foreign CQE %+v accepted", c)
			}
		}
	})
}
