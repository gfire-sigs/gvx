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
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

const (
	mediaTypeDockerLayer     = "application/vnd.docker.image.rootfs.diff.tar"
	mediaTypeDockerLayerGzip = "application/vnd.docker.image.rootfs.diff.tar.gzip"
	mediaTypeDockerLayerZstd = "application/vnd.docker.image.rootfs.diff.tar.zstd"
)

// AppendLayer registers a new image under target. It has the layers of base and one more layer above
// them. The rest of the config stays the same. The cache must hold the layers of base.
//
// path names a regular tar archive, optionally gzip or zstd compressed, or a folder that does not
// overlap the cache directory. The files of a folder belong to root in the image, and a folder that
// base has keeps its owner and mode. The same base and the same layer give the same image ID.
func (c *LayerCache) AppendLayer(base Image, path string, target Reference) (LoadedImage, error) {
	if target.Tag == "" || target.Digest != "" {
		return LoadedImage{}, fmt.Errorf("oci: the name %s of the new image must have a tag and no digest", target.Familiar())
	}
	tree, err := c.openBase(base.LayerDigests)
	if err != nil {
		return LoadedImage{}, err
	}
	defer tree.Close()
	dec, err := c.verifyRecord(base.record)
	if err != nil {
		return LoadedImage{}, err
	}
	layer, diffID, err := c.describeLayer(path, tree)
	if err != nil {
		return LoadedImage{}, err
	}
	cfg, err := appendToConfig(dec.config, len(dec.manifest.Layers), diffID)
	if err != nil {
		return LoadedImage{}, err
	}
	if err := c.addLayer(path, tree, layer, diffID); err != nil {
		return LoadedImage{}, err
	}

	manifest := dec.manifest
	manifest.Subject = nil
	manifest.Config.Digest, manifest.Config.Size, manifest.Config.Data = digest.FromBytes(cfg), int64(len(cfg)), nil
	if manifest.MediaType == mediaTypeDockerManifest {
		layer.MediaType = dockerLayerType(layer.MediaType)
	}
	manifest.Layers = append(slices.Clone(manifest.Layers), layer)
	body, err := json.Marshal(manifest)
	if err != nil {
		return LoadedImage{}, fmt.Errorf("oci: encode the manifest of the new image: %w", err)
	}
	img := LoadedImage{ID: manifest.Config.Digest.String(), Digest: digest.FromBytes(body).String(), Names: []Reference{target}}
	rec := imageRecord{Digest: img.Digest, Architecture: base.Architecture, Manifests: [][]byte{body}, Config: cfg}
	if err := c.registerLoaded(rec, img.Names); err != nil {
		return LoadedImage{}, err
	}
	return img, nil
}

// dockerLayerType returns the type of a layer in a Docker manifest.
func dockerLayerType(oci string) string {
	switch oci {
	case ocispec.MediaTypeImageLayer:
		return mediaTypeDockerLayer
	case ocispec.MediaTypeImageLayerGzip:
		return mediaTypeDockerLayerGzip
	case ocispec.MediaTypeImageLayerZstd:
		return mediaTypeDockerLayerZstd
	}
	return oci
}

// appendToConfig returns the image config raw with one more layer. Fields that this package does not know
// stay in it.
func appendToConfig(raw []byte, layers int, diffID digest.Digest) ([]byte, error) {
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("oci: read the config of the image: %w", err)
	}
	if cfg == nil {
		return nil, errors.New("oci: the config of the image is empty")
	}
	var rootFS map[string]json.RawMessage
	if b := cfg["rootfs"]; b != nil {
		if err := json.Unmarshal(b, &rootFS); err != nil {
			return nil, fmt.Errorf("oci: read rootfs of the image: %w", err)
		}
	}
	var diffIDs []digest.Digest
	if b := rootFS["diff_ids"]; b != nil {
		if err := json.Unmarshal(b, &diffIDs); err != nil {
			return nil, fmt.Errorf("oci: read diff IDs of the image: %w", err)
		}
	}
	if n := len(diffIDs); n != layers {
		return nil, fmt.Errorf("oci: the config of the image lists %d diff IDs for %d layers", n, layers)
	}
	if err := appendToHistory(cfg, layers); err != nil {
		return nil, err
	}
	if rootFS == nil {
		rootFS = make(map[string]json.RawMessage)
	}
	if rootFS["type"] == nil {
		rootFS["type"] = json.RawMessage(`"layers"`)
	}
	var err error
	if rootFS["diff_ids"], err = json.Marshal(append(diffIDs, diffID)); err != nil {
		return nil, fmt.Errorf("oci: encode diff IDs of the new image: %w", err)
	}
	if cfg["rootfs"], err = json.Marshal(rootFS); err != nil {
		return nil, fmt.Errorf("oci: encode rootfs of the new image: %w", err)
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("oci: encode the config of the new image: %w", err)
	}
	return out, nil
}

func appendToHistory(cfg map[string]json.RawMessage, layers int) error {
	raw := cfg["history"]
	if raw == nil {
		return nil
	}
	var history []json.RawMessage
	if err := json.Unmarshal(raw, &history); err != nil {
		return fmt.Errorf("oci: read history of the image: %w", err)
	}
	// An image with no history supplies no metadata for its existing layers.
	if len(history) == 0 {
		return nil
	}
	n := 0
	for i, entry := range history {
		var fields *struct {
			EmptyLayer json.RawMessage `json:"empty_layer"`
		}
		if err := json.Unmarshal(entry, &fields); err != nil || fields == nil {
			return fmt.Errorf("oci: history entry %d of the image must be an object", i)
		}
		switch string(fields.EmptyLayer) {
		case "true":
		case "", "false":
			n++
		default:
			return fmt.Errorf("oci: history entry %d of the image has a non-boolean empty_layer", i)
		}
	}
	if n != layers {
		return fmt.Errorf("oci: the config of the image has %d history entries with layers for %d layers", n, layers)
	}
	var err error
	cfg["history"], err = json.Marshal(append(history, json.RawMessage(`{"created_by":"rungvx image append"}`)))
	if err != nil {
		return fmt.Errorf("oci: encode the history of the new image: %w", err)
	}
	return nil
}

// describeLayer reads the layer at path one time. It returns the descriptor of its bytes and its diff ID.
func (c *LayerCache) describeLayer(path string, base baseTree) (ocispec.Descriptor, digest.Digest, error) {
	src, err := c.openLayerSource(path, base)
	if err != nil {
		return ocispec.Descriptor{}, "", err
	}
	defer src.Close()

	limits := c.getLimits()
	blob, diff := digest.SHA256.Digester(), digest.SHA256.Digester()
	in := &hashingReader{r: newBoundedReader(src, "compressed layer size", limits.MaxBlobBytes, nil), h: blob.Hash()}
	head := bufio.NewReader(in)
	magic, err := head.Peek(magicPeekLen)
	if err != nil && !errors.Is(err, io.EOF) {
		return ocispec.Descriptor{}, "", fmt.Errorf("oci: read layer %s: %w", path, err)
	}
	desc := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayer}
	switch detectCompression(magic) {
	case compressionGzip:
		desc.MediaType = ocispec.MediaTypeImageLayerGzip
	case compressionZstd:
		desc.MediaType = ocispec.MediaTypeImageLayerZstd
	}
	plain, err := openDecompressed(head, limits)
	if err != nil {
		return ocispec.Descriptor{}, "", err
	}
	defer plain.Close()
	bounded := newBoundedReader(plain, "decompressed layer size", limits.MaxLayerBytes, nil)
	if _, err := io.Copy(diff.Hash(), bounded); err != nil {
		return ocispec.Descriptor{}, "", fmt.Errorf("oci: read layer %s: %w", path, err)
	}
	desc.Digest, desc.Size = blob.Digest(), in.n
	return desc, diff.Digest(), nil
}

// addLayer compiles the layer at path into the cache. The content must still be the one that desc
// describes.
func (c *LayerCache) addLayer(path string, base baseTree, desc ocispec.Descriptor, diffID digest.Digest) error {
	key := desc.Digest.Encoded()
	_, compiled := c.HasLayer(key)
	needBlob := c.KeepBlobs() && !c.hasBlobWithSize(desc.Digest, desc.Size)
	if compiled && !needBlob {
		return nil
	}
	src, err := c.openLayerSource(path, base)
	if err != nil {
		return err
	}
	defer src.Close()
	if compiled {
		_, _, err = c.storeBlobFromReader(desc.Digest, desc.Size, src)
	} else {
		spec := layerSpec{key: key, blobHex: key, blobSize: desc.Size, diffID: diffID.Encoded(), keepBlob: needBlob}
		_, _, err = c.compileAndStore(spec, src)
	}
	if err != nil {
		return fmt.Errorf("oci: compile layer %s: %w", path, err)
	}
	return nil
}

// openLayerSource opens a tar archive, or a folder as a tar archive for a layer above base. The caller must
// close it.
func (c *LayerCache) openLayerSource(path string, base baseTree) (io.ReadCloser, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("oci: open the layer: %w", err)
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("oci: layer source %q must be a regular file or a directory", path)
		}
		f, err := openLayerArchive(path)
		if err != nil {
			return nil, fmt.Errorf("oci: open the layer: %w", err)
		}
		// The path can change between Stat and Open.
		opened, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("oci: stat the open layer: %w", err)
		}
		if !opened.Mode().IsRegular() {
			_ = f.Close()
			return nil, fmt.Errorf("oci: layer source %q must be a regular file", path)
		}
		return f, nil
	}
	dir, cacheInfo, err := c.checkLayerDirectory(path, info)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("oci: open the layer: %w", err)
	}
	r, w := io.Pipe()
	s := &folderSource{PipeReader: r, done: make(chan struct{})}
	go func() {
		defer close(s.done)
		err := writeFolder(w, root.FS(), base, cacheInfo)
		_ = w.CloseWithError(errors.Join(err, root.Close()))
	}()
	return s, nil
}

func (c *LayerCache) checkLayerDirectory(path string, info fs.FileInfo) (string, fs.FileInfo, error) {
	dir, err := resolvedLayerPath(path)
	if err != nil {
		return "", nil, fmt.Errorf("oci: resolve the layer directory: %w", err)
	}
	cache, err := resolvedLayerPath(c.dir)
	if err != nil {
		return "", nil, fmt.Errorf("oci: resolve the layer cache directory: %w", err)
	}
	cacheInfo, err := os.Stat(cache)
	if err != nil {
		return "", nil, fmt.Errorf("oci: stat the layer cache directory: %w", err)
	}
	for _, pair := range [...]struct {
		parent fs.FileInfo
		child  string
	}{
		{cacheInfo, dir},
		{info, cache},
	} {
		overlap, err := directoryContains(pair.parent, pair.child)
		if err != nil {
			return "", nil, fmt.Errorf("oci: check layer directory overlap: %w", err)
		}
		if overlap {
			return "", nil, fmt.Errorf("oci: layer directory %q overlaps the layer cache directory %q", path, c.dir)
		}
	}
	return dir, cacheInfo, nil
}

func resolvedLayerPath(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	return filepath.Abs(resolved)
}

// directoryContains compares filesystem identities because even resolved paths can spell a directory
// differently, for example on case-insensitive filesystems or through a directory mount alias.
func directoryContains(parent fs.FileInfo, child string) (bool, error) {
	for {
		info, err := os.Stat(child)
		if err != nil {
			return false, err
		}
		if os.SameFile(parent, info) {
			return true, nil
		}
		next := filepath.Dir(child)
		if next == child {
			return false, nil
		}
		child = next
	}
}

// folderSource is the tar archive of a folder. Close waits until no file of the folder is open.
type folderSource struct {
	*io.PipeReader
	done chan struct{}
}

func (s *folderSource) Close() error {
	err := s.PipeReader.Close()
	<-s.done
	return err
}

// writeFolder writes the files of fsys as a tar archive. Each file belongs to root and keeps its time. A
// folder that base has keeps the owner, the mode, and the time from there.
func writeFolder(w io.Writer, fsys fs.FS, base baseTree, cacheInfo fs.FileInfo) error {
	tw := tar.NewWriter(w)
	err := fs.WalkDir(fsys, ".", func(name string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := fs.Lstat(fsys, name)
		if err != nil {
			return err
		}
		// A bind mount can expose the cache below an unrelated source path.
		if info.IsDir() && cacheInfo != nil && os.SameFile(info, cacheInfo) {
			return fmt.Errorf("oci: %q overlaps the layer cache directory", name)
		}
		if name == "." {
			return nil
		}
		return writeFolderEntry(tw, fsys, name, base, info)
	})
	if err != nil {
		return err
	}
	return tw.Close()
}

func writeFolderEntry(tw *tar.Writer, fsys fs.FS, name string, base baseTree, info fs.FileInfo) error {
	h := &tar.Header{Mode: layerMode(info.Mode()), ModTime: info.ModTime()}
	if info.IsDir() {
		old, err := base.folder(name)
		if err != nil {
			return err
		}
		if old != nil {
			h = old
		}
	}
	h.Name, h.Format = name, tar.FormatPAX
	switch info.Mode().Type() {
	case fs.ModeDir:
		h.Typeflag, h.Name = tar.TypeDir, name+"/"
		return tw.WriteHeader(h)
	case fs.ModeSymlink:
		link, err := fs.ReadLink(fsys, name)
		if err != nil {
			return err
		}
		if filepath.VolumeName(link) != "" {
			return fmt.Errorf("the link %s points to %s, and an image has no drives", name, link)
		}
		h.Typeflag, h.Linkname = tar.TypeSymlink, filepath.ToSlash(link)
		return tw.WriteHeader(h)
	case 0:
	default:
		return fmt.Errorf("%s is not a file, a folder, or a symbolic link", name)
	}
	f, err := fsys.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	h.Typeflag, h.Size = tar.TypeReg, info.Size()
	if err := tw.WriteHeader(h); err != nil {
		return err
	}
	if _, err := io.Copy(tw, f); err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	return nil // the next call of tw gives an error when the file became smaller
}

// layerMode returns the mode of a new file in the image. The file belongs to root, so the setuid and setgid
// bits of the host do not go into the image.
func layerMode(m fs.FileMode) int64 {
	if runtime.GOOS == "windows" {
		return 0o755 // Windows has no mode bits, and docker build uses the same value
	}
	mode := int64(m.Perm())
	if m&fs.ModeSticky != 0 {
		mode |= 0o1000
	}
	return mode
}
