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

package netlink

import (
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// NewRouteSocketTestFixture exposes the existing socket fixture to the
// external tests, which can import the route protocol without a cycle.
func NewRouteSocketTestFixture(t *testing.T) (*inet.TestStack, func(func(*kernel.Task))) {
	t.Helper()
	f := newNlFixture(t, false)
	return f.k.RootNetworkNamespace().Stack().(*nlEventStack).TestStack, f.a.run
}
