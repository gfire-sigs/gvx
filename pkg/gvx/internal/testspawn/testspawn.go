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

// Package testspawn connects package gvx to package pkg/gvx/exttest. Package gvx sets Spawn when it loads.
// Package exttest calls Spawn, so that the tests of extension workers start a helper process with the
// spawn of a sandbox. The Go rule for internal packages keeps every other package out, so no production
// code and no user of the SDK can call it.
package testspawn

import "context"

// Spawn starts a helper process as the sandbox does for PreLockdownEnv.SpawnHelper, but no sandbox
// owns the helper. The spec is a gvx.HelperSpec and the result is a *gvx.HelperProcess. This package
// cannot import gvx, so both types are any. Spawn is nil until package gvx loads.
var Spawn func(ctx context.Context, spec any) (any, error)
