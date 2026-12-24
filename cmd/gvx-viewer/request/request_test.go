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

package request

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

// The window shows the text of the server for a refusal, and all of its reason.
func TestResultRefusal(t *testing.T) {
	t.Parallel()
	// The form of the server for a write to a full disk.
	full := fmt.Sprintf("write %q: no space left on device", "/data/local/tmp/gvx-import-0123456789abcdef")
	for _, tt := range []struct{ name, code, message, want string }{
		{"a full disk", "INTERNAL", full, full},
		{"no message", "INTERNAL", "", "INTERNAL"},
		{"control characters", "INTERNAL", "no\x1b sp\u202eace\n", "no space"},
		{"a long message", "INTERNAL", strings.Repeat("a", 101), strings.Repeat("a", 100)},
		{"a paused sandbox", CodePaused, "sandbox is paused", "the sandbox is paused"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := Result(context.Background(), &ctrl.Error{Code: tt.code, Message: tt.message})
			if e, ok := errors.AsType[*Error](err); !ok || e.Code != tt.code || e.Error() != tt.want {
				t.Errorf("the error is %#v with the text %q, want the code %q and the text %q", err, err, tt.code, tt.want)
			}
		})
	}
}

// Progress during the question about the state starts the limit again.
func TestBudgetProgress(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		grew := make(chan struct{}, 1)
		ctx, end := context.WithCancelCause(t.Context())
		begin := time.Now()
		b := Budget{Limit: 5 * time.Minute, Grew: grew, Paused: func() bool {
			time.Sleep(3 * time.Second)
			return false
		}}
		go b.Watch(ctx, end)
		time.Sleep(5*time.Minute + time.Second)
		grew <- struct{}{}
		<-ctx.Done()
		// Each of the two questions takes 3 seconds after its limit.
		if d, err := time.Since(begin), context.Cause(ctx); d != 10*time.Minute+6*time.Second || err != LimitError(5*time.Minute) {
			t.Errorf("the request ended after %v with %v, want 10m6s with the end of the limit", d, err)
		}
	})
}
