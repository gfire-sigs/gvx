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

package checkquiesce_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"z.gfire.dev/gvx/tools/gvisorlint/checkquiesce"
)

// TestAnalyzer verifies that the analyzer flags bare go statements and every
// reference to a callback registration API in pkg/sentry/iouring and in the
// io_uring files of pkg/sentry/syscalls/linux, accepts only the allowlisted
// wrappers in their files and test files, and ignores other files and
// packages.
func TestAnalyzer(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), checkquiesce.Analyzer,
		"z.gfire.dev/gvx/pkg/sentry/iouring",
		"z.gfire.dev/gvx/pkg/sentry/syscalls/linux",
		"z.gfire.dev/gvx/pkg/other",
	)
}
