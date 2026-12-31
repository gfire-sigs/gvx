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

package oci

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// writeLayer writes a layer to a file and returns its path.
func writeLayer(t *testing.T, raw []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "layer.tar")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func mustReference(t *testing.T, name string) Reference {
	t.Helper()
	ref, err := ParseReference(name)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

// baseImage pulls an image with one file into a new cache.
func baseImage(t *testing.T) (*LayerCache, Image) {
	t.Helper()
	reg := newFakeRegistry(t)
	cache := newCache(t)
	pullTagged(t, reg, cache, newImageWithCreated(t, "A=1", "2026-01-02T03:04:05Z", layerOf(t, "base", "old")), "v1")
	return cache, listImages(t, cache)[0]
}

// topLayer returns the files of the highest layer of the image name.
func topLayer(t *testing.T, cache *LayerCache, name Reference) (*ResolvedImage, map[string]*node) {
	t.Helper()
	img, err := cache.LoadCachedImage(name.BaseURL(), name.Repository, name.Tag, storeArch)
	if err != nil {
		t.Fatalf("LoadCachedImage(%s): %v", name.Familiar(), err)
	}
	t.Cleanup(func() { _ = img.Close() })
	return img, readImage(t, img.LayerPaths[len(img.LayerPaths)-1])
}

func TestAppendLayerAcceptsEachCompression(t *testing.T) {
	raw := buildTar(t, dirEntry("etc"), fileEntry("etc/added", "new"))
	var ids []string
	for _, tc := range []struct {
		name, mediaType string
		layer           []byte
	}{
		{"none", ocispec.MediaTypeImageLayer, raw},
		{"gzip", ocispec.MediaTypeImageLayerGzip, gzipBytes(t, raw)},
		{"zstd", ocispec.MediaTypeImageLayerZstd, zstdBytes(t, raw)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache, base := baseImage(t)
			target := mustReference(t, "mine:dev")
			img, err := cache.AppendLayer(base, writeLayer(t, tc.layer), target)
			if err != nil {
				t.Fatalf("AppendLayer: %v", err)
			}
			ids = append(ids, img.ID)
			got, tree := topLayer(t, cache, target)
			if n := tree["/etc/added"]; n == nil || string(n.content) != "new" {
				t.Errorf("the layer has the files %v, want /etc/added", treeSummary(tree))
			}
			if want := append(slices.Clone(base.LayerDigests), sha256Digest(tc.layer)); !slices.Equal(normalized(got.LayerDigests), normalized(want)) {
				t.Errorf("layers = %v, want %v", got.LayerDigests, want)
			}
			dec, err := cache.verifyRecord(find(t, cache, img.ID).record)
			if err != nil {
				t.Fatal(err)
			}
			if mt := dec.manifest.Layers[1].MediaType; mt != tc.mediaType {
				t.Errorf("the type of the layer is %s, want %s", mt, tc.mediaType)
			}
		})
	}
	// The ID is the digest of the config, which has only the digests of the uncompressed layers.
	if len(ids) == 3 && (ids[0] != ids[1] || ids[1] != ids[2]) {
		t.Errorf("one layer gives the image IDs %v, want one ID", ids)
	}
}

func normalized(digests []string) []string {
	var out []string
	for _, d := range digests {
		out = append(out, normalizeDigestHex(d))
	}
	return out
}

// find returns the image with the ID id.
func find(t *testing.T, cache *LayerCache, id string) Image {
	t.Helper()
	for _, img := range listImages(t, cache) {
		if img.ID == id {
			return img
		}
	}
	t.Fatalf("the cache lists no image %s", id)
	return Image{}
}

// changeConfig applies change to the config of img and puts the new digest in the manifest.
func changeConfig(t *testing.T, img *testImage, change func(cfg map[string]any)) {
	t.Helper()
	var cfg map[string]any
	var manifest ocispec.Manifest
	if err := errors.Join(json.Unmarshal(img.config, &cfg), json.Unmarshal(img.manifest, &manifest)); err != nil {
		t.Fatal(err)
	}
	change(cfg)
	var err error
	if img.config, err = json.Marshal(cfg); err != nil {
		t.Fatal(err)
	}
	manifest.Config.Digest, manifest.Config.Size = digest.FromBytes(img.config), int64(len(img.config))
	if img.manifest, err = json.Marshal(manifest); err != nil {
		t.Fatal(err)
	}
}

func TestAppendLayerKeepsTheConfigOfTheBase(t *testing.T) {
	img0 := newImageWithCreated(t, "A=1", "2026-01-02T03:04:05Z", layerOf(t, "base", "old"))
	changeConfig(t, img0, func(cfg map[string]any) {
		cfg["os.version"], cfg["other"] = "1", map[string]any{"a": "b"}
		cfg["config"].(map[string]any)["Healthcheck"] = map[string]any{"Test": []string{"CMD", "true"}}
		cfg["rootfs"].(map[string]any)["extension"] = "keep"
		cfg["history"] = json.RawMessage(`[{"created_by":"ENV A=1","empty_layer":true},{"created_by":"COPY base /base","empty_layer":false,"extension":{"owner":"root"}}]`)
	})
	reg, cache := newFakeRegistry(t), newCache(t)
	pullTagged(t, reg, cache, img0, "v1")
	base := listImages(t, cache)[0]
	layer := writeLayer(t, layerOf(t, "added", "new"))
	img, err := cache.AppendLayer(base, layer, mustReference(t, "mine:dev"))
	if err != nil {
		t.Fatal(err)
	}
	var before, after map[string]any
	if err := errors.Join(json.Unmarshal(base.record.Config, &before), json.Unmarshal(find(t, cache, img.ID).record.Config, &after)); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"architecture", "os", "created", "config", "os.version", "other"} {
		b, _ := json.Marshal(before[key])
		a, _ := json.Marshal(after[key])
		if before[key] == nil || !bytes.Equal(a, b) {
			t.Errorf("%s = %s, want %s", key, a, b)
		}
	}
	if got := after["rootfs"].(map[string]any)["extension"]; got != "keep" {
		t.Errorf("rootfs extension = %v, want keep", got)
	}
	history, _ := json.Marshal(after["history"])
	wantHistory := `[{"created_by":"ENV A=1","empty_layer":true},{"created_by":"COPY base /base","empty_layer":false,"extension":{"owner":"root"}},{"created_by":"rungvx image append"}]`
	if string(history) != wantHistory {
		t.Errorf("history = %s, want %s", history, wantHistory)
	}
	if again, err := cache.AppendLayer(base, layer, mustReference(t, "mine:again")); err != nil || again.ID != img.ID || again.Digest != img.Digest {
		t.Errorf("a second call gives (%+v, %v), want the ID %s", again, err, img.ID)
	}
	if now := find(t, cache, base.ID); !slices.Equal(now.RepoTags(), base.RepoTags()) || !slices.Equal(now.LayerDigests, base.LayerDigests) {
		t.Errorf("the base is now %+v, want %+v", now, base)
	}
}

// The new image is a base for one more layer, and the save of all its layers needs no registry.
func TestAppendLayerTwiceThenSave(t *testing.T) {
	cache, base := baseImage(t)
	cache.SetKeepBlobs(true)
	if _, err := cache.AppendLayer(base, writeLayer(t, layerOf(t, "one", "1")), mustReference(t, "mine:1")); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if err := saveByName(t, cache, &archive, "mine:1"); !errors.Is(err, ErrNoRegistrySource) || !strings.Contains(err.Error(), "image append") {
		t.Errorf("save without the blob of the base gives %v, want %v and the name of the command", err, ErrNoRegistrySource)
	}

	// The same steps with a base that came with its blobs.
	reg := newFakeRegistry(t)
	cache = newCache(t)
	cache.SetKeepBlobs(true)
	pullTagged(t, reg, cache, newTestImage(t, storeArch, "A=1", layerOf(t, "base", "old"), layerOf(t, "upper", "old")), "v1")
	base = listImages(t, cache)[0]
	reg.srv.Close()
	for _, name := range []string{"one", "two"} {
		img, err := cache.AppendLayer(base, writeLayer(t, layerOf(t, name, name)), mustReference(t, "mine:"+name))
		if err != nil {
			t.Fatal(err)
		}
		base = find(t, cache, img.ID)
	}
	archive.Reset()
	if err := saveByName(t, cache, &archive, "mine:two"); err != nil {
		t.Fatalf("save: %v", err)
	}
	other := newCache(t)
	loaded, err := LoadArchive(&archive, other, storeArch)
	if err != nil || len(loaded) != 1 || loaded[0].ID != base.ID {
		t.Fatalf("load gives %+v and %v, want the image %s", loaded, err, base.ID)
	}
	got := find(t, other, base.ID)
	if len(got.LayerDigests) != 4 {
		t.Errorf("the loaded image has %d layers, want 4", len(got.LayerDigests))
	}
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(got.record.Config, &cfg); err != nil {
		t.Fatal(err)
	}
	if raw, ok := cfg["history"]; ok {
		t.Errorf("the loaded image has history %s, want no history field", raw)
	}
}

// A layer that an earlier image compiled without its blob gets the blob now.
func TestAppendLayerStoresTheBlobOfAKnownLayer(t *testing.T) {
	cache, base := baseImage(t)
	raw := layerOf(t, "added", "new")
	for _, keep := range []bool{false, true} {
		cache.SetKeepBlobs(keep)
		if _, err := cache.AppendLayer(base, writeLayer(t, raw), mustReference(t, "mine:dev")); err != nil {
			t.Fatal(err)
		}
		if got := cache.hasBlobWithSize(digest.FromBytes(raw), int64(len(raw))); got != keep {
			t.Errorf("with KeepBlobs %v, the cache has the blob: %v", keep, got)
		}
	}
}

// A Docker manifest gets the Docker type of the layer, because a registry can refuse a mix. The new manifest
// does not refer to the subject of the base.
func TestAppendLayerKeepsTheFormatOfTheManifest(t *testing.T) {
	raw := layerOf(t, "added", "new")
	for _, tc := range []struct {
		layer []byte
		want  string
	}{
		{raw, "application/vnd.docker.image.rootfs.diff.tar"},
		{gzipBytes(t, raw), "application/vnd.docker.image.rootfs.diff.tar.gzip"},
		{zstdBytes(t, raw), "application/vnd.docker.image.rootfs.diff.tar.zstd"},
	} {
		img := newTestImage(t, storeArch, "A=1", layerOf(t, "base", "old"))
		var manifest ocispec.Manifest
		if err := json.Unmarshal(img.manifest, &manifest); err != nil {
			t.Fatal(err)
		}
		manifest.MediaType, manifest.Config.MediaType = mediaTypeDockerManifest, mediaTypeDockerConfig
		manifest.Layers[0].MediaType = mediaTypeDockerLayerGzip
		manifest.Subject = &manifest.Layers[0]
		var err error
		if img.manifest, err = json.Marshal(manifest); err != nil {
			t.Fatal(err)
		}
		reg, cache := newFakeRegistry(t), newCache(t)
		pullTagged(t, reg, cache, img, "v1")
		out, err := cache.AppendLayer(listImages(t, cache)[0], writeLayer(t, tc.layer), mustReference(t, "mine:dev"))
		if err != nil {
			t.Fatal(err)
		}
		dec, err := cache.verifyRecord(find(t, cache, out.ID).record)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{dec.manifest.MediaType, dec.manifest.Config.MediaType, dec.manifest.Layers[0].MediaType, dec.manifest.Layers[1].MediaType}
		if want := []string{mediaTypeDockerManifest, mediaTypeDockerConfig, mediaTypeDockerLayerGzip, tc.want}; !slices.Equal(got, want) {
			t.Errorf("types = %q, want %q", got, want)
		}
		if dec.manifest.Subject != nil {
			t.Errorf("the new manifest has the subject %+v", dec.manifest.Subject)
		}
	}
}

func TestAppendLayerRefusals(t *testing.T) {
	cache, base := baseImage(t)
	good := writeLayer(t, layerOf(t, "added", "new"))
	noDiffIDs, wrongLayer := base, base
	noDiffIDs.record.Config = []byte(`{"architecture":"amd64","os":"linux"}`)
	var manifest ocispec.Manifest
	if err := json.Unmarshal(base.record.Manifests[0], &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.Config.Digest, manifest.Config.Size = digest.FromBytes(noDiffIDs.record.Config), int64(len(noDiffIDs.record.Config))
	body, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	noDiffIDs.record.Manifests, noDiffIDs.record.Digest = [][]byte{body}, digest.FromBytes(body).String()
	wrongLayer.LayerDigests = []string{"sha256:" + strings.Repeat("a", 64)}

	small := DefaultLimits()
	small.MaxLayerBytes = 1024
	for _, tc := range []struct {
		name   string
		base   Image
		layer  string
		target Reference
		limits Limits
		want   string
	}{
		{"digest as name", base, good, Reference{Registry: "docker.io", Repository: "library/mine", Digest: base.Digest}, DefaultLimits(), "must have a tag and no digest"},
		{"layer of the base is gone", wrongLayer, good, mustReference(t, "mine:dev"), DefaultLimits(), "does not hold layer"},
		{"no diff IDs", noDiffIDs, good, mustReference(t, "mine:dev"), DefaultLimits(), "0 diff IDs for 1 layers"},
		{"no file", base, good + ".absent", mustReference(t, "mine:dev"), DefaultLimits(), "open the layer"},
		{"not a tar archive", base, writeLayer(t, bytes.Repeat([]byte("x"), 2048)), mustReference(t, "mine:dev"), DefaultLimits(), "tar"},
		{"a path outside", base, writeLayer(t, buildTar(t, fileEntry("../x", ""))), mustReference(t, "mine:dev"), DefaultLimits(), "escapes the layer root"},
		{"too large", base, good, mustReference(t, "mine:dev"), small, "exceeds the limit of 1024"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := cache.SetLimits(tc.limits); err != nil {
				t.Fatal(err)
			}
			if _, err := cache.AppendLayer(tc.base, tc.layer, tc.target); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("AppendLayer gives %v, want %q", err, tc.want)
			}
			if images := listImages(t, cache); len(images) != 1 {
				t.Errorf("the cache lists %d images, want only the base", len(images))
			}
		})
	}
}

func TestAppendToConfigRefusesNull(t *testing.T) {
	if out, err := appendToConfig([]byte("null"), 0, digest.FromString("x")); err == nil {
		t.Errorf("appendToConfig gives %s, want an error", out)
	}
}

func TestAppendToConfigHistory(t *testing.T) {
	oldID, newID := digest.FromString("old"), digest.FromString("new")
	for _, tc := range []struct {
		name    string
		history string
		want    string
	}{
		{"absent", "", ""},
		{"empty list", `[]`, ""},
		{"null", `null`, ""},
		{"not a list", `{}`, "read history"},
		{"non-object entry", `[false]`, "must be an object"},
		{"null entry", `[null]`, "must be an object"},
		{"non-boolean empty layer", `[{"empty_layer":"true"}]`, "non-boolean empty_layer"},
		{"null empty layer", `[{"empty_layer":null}]`, "non-boolean empty_layer"},
		{"too few", `[{"empty_layer":true}]`, "0 history entries with layers for 1 layers"},
		{"too many", `[{},{}]`, "2 history entries with layers for 1 layers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"rootfs":{"type":"layers","diff_ids":["` + oldID.String() + `"]}`
			if tc.history != "" {
				raw += `,"history":` + tc.history
			}
			out, err := appendToConfig([]byte(raw+"}"), 1, newID)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("appendToConfig = (%s, %v), want error containing %q", out, err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var cfg struct {
				History json.RawMessage `json:"history"`
				RootFS  ocispec.RootFS  `json:"rootfs"`
			}
			if err := json.Unmarshal(out, &cfg); err != nil {
				t.Fatal(err)
			}
			if string(cfg.History) != tc.history {
				t.Errorf("history = %s, want %s", cfg.History, tc.history)
			}
			if want := []digest.Digest{oldID, newID}; !slices.Equal(cfg.RootFS.DiffIDs, want) {
				t.Errorf("diff IDs = %v, want %v", cfg.RootFS.DiffIDs, want)
			}
		})
	}
}

func TestAppendLayerRejectsInconsistentHistory(t *testing.T) {
	img := newTestImage(t, storeArch, "A=1", layerOf(t, "base", "old"))
	changeConfig(t, img, func(cfg map[string]any) {
		cfg["history"] = json.RawMessage(`[{},{}]`)
	})
	reg, cache := newFakeRegistry(t), newCache(t)
	pullTagged(t, reg, cache, img, "v1")
	base := listImages(t, cache)[0]
	target := mustReference(t, reg.ref("v1"))
	added := layerOf(t, "added", "new")
	if _, err := cache.AppendLayer(base, writeLayer(t, added), target); err == nil || !strings.Contains(err.Error(), "2 history entries with layers for 1 layers") {
		t.Fatalf("AppendLayer = %v, want history count error", err)
	}
	if images := listImages(t, cache); len(images) != 1 || images[0].ID != base.ID || !slices.Equal(images[0].RepoTags(), base.RepoTags()) {
		t.Errorf("the failed append changed the base tag: %+v", images)
	}
	if _, ok := cache.HasLayer(digest.FromBytes(added).Encoded()); ok {
		t.Error("the failed append installed the layer")
	}
}

// The content can change between the two reads. Then no layer goes into the cache.
func TestAddLayerRefusesAnotherContent(t *testing.T) {
	cache := newCache(t)
	layer := writeLayer(t, layerOf(t, "added", "new"))
	desc, diffID, err := cache.describeLayer(layer, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(layer, layerOf(t, "added", "bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cache.addLayer(layer, nil, desc, diffID); !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("addLayer gives %v, want %v", err, ErrDigestMismatch)
	}
	if _, ok := cache.HasLayer(desc.Digest.String()); ok {
		t.Error("the cache has the layer")
	}
}

// The first read also obeys the limits, so a small file with a very large content cannot stop the command.
func TestDescribeLayerObeysTheLimits(t *testing.T) {
	cache := newCache(t)
	layer := writeLayer(t, gzipBytes(t, layerOf(t, "zeros", strings.Repeat("0", 1<<20))))
	blob, content := DefaultLimits(), DefaultLimits()
	blob.MaxBlobBytes, content.MaxLayerBytes = 100, 1<<20
	for what, limits := range map[string]Limits{"compressed layer size": blob, "decompressed layer size": content} {
		if err := cache.SetLimits(limits); err != nil {
			t.Fatal(err)
		}
		var limit *LimitError
		if _, _, err := cache.describeLayer(layer, nil); !errors.As(err, &limit) || limit.What != what {
			t.Errorf("describeLayer gives %v, want an error for the %s", err, what)
		}
	}
}

// After Close, the program that writes the archive has no file of the folder open.
func TestFolderSourceClose(t *testing.T) {
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, "large"), make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := newCache(t).openLayerSource(folder, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(src, make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	if err := src.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-src.(*folderSource).done:
	default:
		t.Error("the folder is still open after Close")
	}
}

func TestAppendLayerOfAFolder(t *testing.T) {
	cache, base := baseImage(t)
	folder := t.TempDir()
	if err := errors.Join(
		os.MkdirAll(filepath.Join(folder, "system", "app"), 0o755),
		os.WriteFile(filepath.Join(folder, "system", "app", "a.apk"), []byte("app"), 0o640),
		os.WriteFile(filepath.Join(folder, "system", "empty"), nil, 0o755),
		os.Mkdir(filepath.Join(folder, "shared"), 0o755),
		os.Chmod(filepath.Join(folder, "shared"), 0o777|fs.ModeSticky),
		os.Chmod(filepath.Join(folder, "system", "empty"), 0o755|fs.ModeSetuid|fs.ModeSetgid),
	); err != nil {
		t.Fatal(err)
	}
	target := mustReference(t, "mine:dev")
	if _, err := cache.AppendLayer(base, folder, target); err != nil {
		t.Fatal(err)
	}
	_, tree := topLayer(t, cache, target)
	mode := map[string]uint16{"/system/app": 0o755, "/system/app/a.apk": 0o640, "/system/empty": 0o755, "/shared": 0o1777}
	if runtime.GOOS == "windows" {
		mode["/system/app/a.apk"], mode["/shared"] = 0o755, 0o755
	}
	for name, want := range mode {
		if n := tree[name]; n == nil || n.uid != 0 || n.gid != 0 || n.mode&0o7777 != want {
			t.Errorf("%s = %+v, want a file of root with the mode %o", name, n, want)
		}
	}
	if n := tree["/system/app/a.apk"]; n != nil && string(n.content) != "app" {
		t.Errorf("the file has the content %q", n.content)
	}
}

func TestAppendLayerDirectoryCacheOverlap(t *testing.T) {
	parent := t.TempDir()
	cacheDir := filepath.Join(parent, "cache")
	cache, err := newCacheAt(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	reg := newFakeRegistry(t)
	pullTagged(t, reg, cache, newTestImage(t, storeArch, "A=1", layerOf(t, "base", "old")), "v1")
	base := listImages(t, cache)[0]
	original := mustReference(t, reg.ref("v1"))
	child := filepath.Join(cacheDir, "child")
	sibling := cacheDir + "-folder"
	for _, dir := range []string{child, sibling} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sibling, "added"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries := func() []string {
		t.Helper()
		dirs, err := os.ReadDir(cacheDir)
		if err != nil {
			t.Fatal(err)
		}
		names := make([]string, len(dirs))
		for i, d := range dirs {
			names[i] = d.Name()
		}
		return names
	}
	before := entries()
	reject := func(t *testing.T, c *LayerCache, source string) {
		t.Helper()
		if _, err := c.AppendLayer(base, source, original); err == nil || !strings.Contains(err.Error(), "overlaps the layer cache directory") {
			t.Fatalf("AppendLayer(%q) = %v, want a cache overlap error", source, err)
		}
		if after := entries(); !slices.Equal(before, after) {
			t.Errorf("cache contents changed: %v, want %v", after, before)
		}
		if imgs := listImages(t, c); len(imgs) != 1 || imgs[0].ID != base.ID || !slices.Equal(imgs[0].RepoTags(), base.RepoTags()) {
			t.Errorf("the failed append changed the base tag: %+v", imgs)
		}
	}
	t.Run("equal", func(t *testing.T) { reject(t, cache, cacheDir) })
	t.Run("above", func(t *testing.T) { reject(t, cache, parent) })
	t.Run("below", func(t *testing.T) { reject(t, cache, child) })
	t.Run("symlinks", func(t *testing.T) {
		alias := filepath.Join(t.TempDir(), "alias")
		if err := os.Symlink(parent, alias); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("cannot create symlinks: %v", err)
			}
			t.Fatal(err)
		}
		reject(t, cache, filepath.Join(alias, "cache"))
		reject(t, cache, alias)
		reject(t, cache, filepath.Join(alias, "cache", "child"))
		aliasedCache, err := newCacheAt(filepath.Join(alias, "cache"))
		if err != nil {
			t.Fatal(err)
		}
		reject(t, aliasedCache, parent)
		reject(t, aliasedCache, child)

		link := filepath.Join("..", "cache")
		if err := os.Symlink(link, filepath.Join(sibling, "link")); err != nil {
			t.Fatal(err)
		}
		target := mustReference(t, "mine:linked")
		if _, err := cache.AppendLayer(base, filepath.Join(alias, filepath.Base(sibling)), target); err != nil {
			t.Fatal(err)
		}
		_, tree := topLayer(t, cache, target)
		if got := tree["/link"]; got == nil || got.target != filepath.ToSlash(link) {
			t.Errorf("link into cache = %+v, want symlink to %s", got, filepath.ToSlash(link))
		}
	})
	t.Run("sibling with shared prefix", func(t *testing.T) {
		target := mustReference(t, "mine:sibling")
		if _, err := cache.AppendLayer(base, sibling, target); err != nil {
			t.Fatal(err)
		}
		_, tree := topLayer(t, cache, target)
		if got := tree["/added"]; got == nil || string(got.content) != "new" {
			t.Errorf("sibling layer file = %+v, want content new", got)
		}
	})
}

func ownedDir(name string, mode int64, uid int) tarEntry {
	e := dirEntry(name)
	e.hdr.Mode, e.hdr.Uid, e.hdr.Gid = mode, uid, uid+1
	return e
}

// writeFiles creates one file for each name in a new folder.
func writeFiles(t *testing.T, names ...string) string {
	t.Helper()
	folder := t.TempDir()
	for _, name := range names {
		p := filepath.Join(folder, filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte("x"), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	return folder
}

// A folder that the image has keeps its owner and mode, because the highest layer decides them. Only the
// folder that a guest sees counts: a higher layer can change, delete, or replace the folder of a lower one.
func TestAppendLayerKeepsTheFoldersOfTheBase(t *testing.T) {
	reg, cache := newFakeRegistry(t), newCache(t)
	pullTagged(t, reg, cache, newTestImage(t, storeArch, "A=1",
		buildTar(t, ownedDir("low", 0o711, 1), ownedDir("low/in", 0o1777, 2), ownedDir("both", 0o700, 3), ownedDir("gone", 0o700, 4),
			ownedDir("opaque", 0o700, 5), ownedDir("opaque/in", 0o700, 6), ownedDir("file", 0o700, 7), ownedDir("file/in", 0o700, 7)),
		buildTar(t, ownedDir("both", 0o1770, 13), fileEntry(".wh.gone", ""), ownedDir("opaque", 0o750, 15),
			fileEntry("opaque/.wh..wh..opq", ""), fileEntry("file", "")),
		buildTar(t, ownedDir("file", 0o705, 27)),
	), "v1")
	target := mustReference(t, "mine:dev")
	folder := writeFiles(t, "low/in/x", "both/x", "gone/x", "opaque/in/x", "file/in/x", "new/x")
	base := listImages(t, cache)[0]
	if _, err := cache.AppendLayer(base, folder, target); err != nil {
		t.Fatal(err)
	}
	layers, err := cache.openBase(base.LayerDigests)
	if err != nil {
		t.Fatal(err)
	}
	defer layers.Close()
	if low, err := layers.folder("low"); err != nil || low == nil || !low.ModTime.Equal(epoch) {
		t.Errorf("the folder low has the header %+v and the error %v, want the time %v", low, err, epoch)
	}
	_, tree := topLayer(t, cache, target)
	for name, want := range map[string]struct {
		mode uint16
		uid  uint32
	}{
		"/low": {0o711, 1}, "/low/in": {0o1777, 2}, "/both": {0o1770, 13}, "/opaque": {0o750, 15}, "/file": {0o705, 27},
		"/gone": {0o755, 0}, "/opaque/in": {0o755, 0}, "/file/in": {0o755, 0}, "/new": {0o755, 0},
	} {
		gid := want.uid + 1
		if want.uid == 0 {
			gid = 0
		}
		if n := tree[name]; n == nil || n.uid != want.uid || n.gid != gid || n.mode&0o7777 != want.mode {
			t.Errorf("%s = %+v, want the owner %d:%d and the mode %o", name, n, want.uid, gid, want.mode)
		}
	}
	if n := tree["/low/in/x"]; n == nil || n.uid != 0 {
		t.Errorf("/low/in/x = %+v, want a file of root", n)
	}
}

// A folder in place of a link hides all files that the link shows, such as /bin on Debian.
func TestAppendLayerRefusesAFolderInPlaceOfALink(t *testing.T) {
	reg, cache := newFakeRegistry(t), newCache(t)
	pullTagged(t, reg, cache, newTestImage(t, storeArch, "A=1",
		buildTar(t, dirEntry("usr"), dirEntry("usr/bin"), dirEntry("usr/lib")),
		buildTar(t, symlinkEntry("bin", "usr/bin"), dirEntry("usr"), symlinkEntry("usr/lib", "../lib"), fileEntry("data", "")),
	), "v1")
	base := listImages(t, cache)[0]
	for name, want := range map[string]string{
		"bin/tool":   "the image has a link from bin to usr/bin",
		"usr/lib/so": "the image has a link from usr/lib to ../lib",
		"data/x":     "the image has the file data",
	} {
		if _, err := cache.AppendLayer(base, writeFiles(t, name), mustReference(t, "mine:dev")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("a folder with %s gives %v, want %q", name, err, want)
		}
	}
	if images := listImages(t, cache); len(images) != 1 {
		t.Errorf("the cache lists %d images, want only the base", len(images))
	}
	// A file can replace a link, and an archive has no such rule.
	for _, layer := range []string{writeFiles(t, "bin"), writeLayer(t, buildTar(t, dirEntry("bin"), fileEntry("bin/tool", "")))} {
		if _, err := cache.AppendLayer(base, layer, mustReference(t, "mine:dev")); err != nil {
			t.Errorf("the layer gives %v", err)
		}
	}
}

// lockedFS refuses to list the folder d.
type lockedFS struct{ fstest.MapFS }

func (f lockedFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if name == "d" {
		return nil, fs.ErrPermission
	}
	return f.MapFS.ReadDir(name)
}

func TestWriteFolderRefusesNestedCacheIdentity(t *testing.T) {
	dir := writeFiles(t, "nested/cache/blob")
	cache, err := os.Stat(filepath.Join(dir, "nested", "cache"))
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the walk independently of the preflight path checks. A bind
	// mount exposes the same directory identity under a different name.
	err = writeFolder(io.Discard, os.DirFS(dir), nil, cache)
	if err == nil || !strings.Contains(err.Error(), "overlaps the layer cache directory") {
		t.Fatalf("walking a nested cache: got %v, want overlap error", err)
	}
}

func TestWriteFolder(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var out bytes.Buffer
	err := writeFolder(&out, fstest.MapFS{
		"d":      {Mode: fs.ModeDir | 0o755, ModTime: at},
		"d/file": {Data: []byte("data"), Mode: 0o644, ModTime: at},
		"d/link": {Data: []byte("file"), Mode: fs.ModeSymlink | 0o777, ModTime: at},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for r := tar.NewReader(&out); ; {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" || !h.ModTime.Equal(at) {
			t.Errorf("%s has the header %+v, want the owner 0:0 and the time %v", h.Name, h, at)
		}
		got = append(got, string(h.Typeflag)+" "+h.Name+" "+h.Linkname)
	}
	if want := []string{"5 d/ ", "0 d/file ", "2 d/link file"}; !slices.Equal(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

func TestWriteFolderRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		fsys fs.FS
		want string
		only string // the only system with this case, or empty for all
	}{
		{"a pipe", fstest.MapFS{"pipe": {Mode: fs.ModeNamedPipe}}, "pipe is not a file, a folder, or a symbolic link", ""},
		{"a folder without a right to read it", lockedFS{fstest.MapFS{"d/file": {}}}, fs.ErrPermission.Error(), ""},
		{"a link to a drive", fstest.MapFS{"link": {Data: []byte(`C:\x`), Mode: fs.ModeSymlink}}, "an image has no drives", "windows"},
	} {
		if tc.only != "" && tc.only != runtime.GOOS {
			continue
		}
		if err := writeFolder(io.Discard, tc.fsys, nil, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s gives %v, want %q", tc.name, err, tc.want)
		}
	}
}
