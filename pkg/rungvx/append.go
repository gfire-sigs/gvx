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
	"context"
	"fmt"
	"io"

	"z.gfire.dev/gvx/pkg/oci"
)

// appendSubcommand implements "rungvx image append IMAGE LAYER NEW_IMAGE".
func appendSubcommand(_ context.Context, args []string, stdout, stderr io.Writer) int {
	const name = "image append"
	fs := newImageFlagSet(name, stderr)
	cacheFlags := addImageCacheFlags(fs)
	keepBlobs := addKeepBlobsFlag(fs)
	if code, stop := parseImageFlags(fs, args); stop {
		return code
	}
	if fs.NArg() != 3 {
		return imageUsageError(stderr, name, "want IMAGE, LAYER, and NEW_IMAGE arguments, got %d", fs.NArg())
	}
	source, layer, targetName := fs.Arg(0), fs.Arg(1), fs.Arg(2)
	target, err := oci.ParseReference(targetName)
	if err != nil {
		return imageUsageError(stderr, name, "%v", err)
	}
	if target.Digest != "" {
		return imageUsageError(stderr, name, "the name %q of the new image must not have a digest", targetName)
	}

	cache, arch, exists, err := cacheFlags.openExisting()
	if err != nil {
		return imageFail(stderr, name, err)
	}
	if !exists {
		return imageFail(stderr, name, imageNotFound(source, oci.ErrNotCached))
	}
	cache.SetKeepBlobs(*keepBlobs)
	sel, err := cache.Select(source, arch)
	if err != nil {
		return imageFail(stderr, name, imageNotFound(source, err))
	}
	if _, err := cache.AppendLayer(sel.Images[0], layer, target); err != nil {
		return imageFail(stderr, name, err)
	}
	_, _ = fmt.Fprintf(stdout, "Created image: %s\n", target.Familiar())
	return 0
}
