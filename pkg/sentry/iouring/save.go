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

package iouring

import (
	"context"
	"errors"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// ErrBusy reports that active io_uring state prevents a checkpoint save.
var ErrBusy = errors.New("iouring: in-flight work prevents checkpoint")

// QuiesceForSave prepares io_uring state on k for a checkpoint save. Until
// full checkpoint support lands in M13, it returns ErrBusy whenever k holds
// any open ring.
func QuiesceForSave(_ context.Context, k *kernel.Kernel, _ time.Duration) error {
	if k == nil {
		return nil
	}
	reg := registryFor(k)
	if reg.ringCount() > 0 || reg.workerCount() > 0 || reg.sqPollActiveCount() > 0 {
		return ErrBusy
	}
	return nil
}

// ResumeAfterSave restarts io_uring background activity paused by
// QuiesceForSave after a checkpoint attempt finishes.
func ResumeAfterSave(_ *kernel.Kernel) {}
