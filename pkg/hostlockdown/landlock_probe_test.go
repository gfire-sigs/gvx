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

package hostlockdown

import (
	"errors"
	"runtime"
	"sync"
	"testing"
)

func TestProbeLandlockABIConcurrent(t *testing.T) {
	const workers = 8
	abis := make([]int, workers)
	errs := make([]error, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			abis[idx], errs[idx] = ProbeLandlockABI()
		}(i)
	}
	close(start)
	wg.Wait()

	for i := 1; i < workers; i++ {
		if abis[i] != abis[0] || ((errs[i] == nil) != (errs[0] == nil)) {
			t.Fatalf("ProbeLandlockABI inconsistent across goroutines: [0]=(%d, %v), [%d]=(%d, %v)", abis[0], errs[0], i, abis[i], errs[i])
		}
		if errs[0] != nil && errs[i].Error() != errs[0].Error() {
			t.Fatalf("ProbeLandlockABI error text mismatch: [0]=%q, [%d]=%q", errs[0], i, errs[i])
		}
	}

	if runtime.GOOS != "linux" {
		if abis[0] != 0 || !errors.Is(errs[0], ErrUnsupported) {
			t.Fatalf("ProbeLandlockABI on %s = (%d, %v), want (0, ErrUnsupported)", runtime.GOOS, abis[0], errs[0])
		}
		return
	}
	if errs[0] != nil {
		if abis[0] != 0 || !errors.Is(errs[0], ErrUnsupported) {
			t.Fatalf("ProbeLandlockABI on linux returned (%d, %v), want (0, ErrUnsupported) on error", abis[0], errs[0])
		}
		return
	}
	if abis[0] < 1 {
		t.Fatalf("ProbeLandlockABI returned (%d, nil), want abi >= 1", abis[0])
	}
}
