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
	"fmt"
	"slices"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/erofs"
)

// baseTree shows the folders of an image as a guest sees them, with all layers above each other.
type baseTree []*erofs.Image // from the highest layer to the lowest

// openBase opens the cached layers of an image. The caller must close the tree.
func (c *LayerCache) openBase(layers []string) (baseTree, error) {
	var t baseTree
	for _, l := range slices.Backward(layers) {
		img, err := c.openLayerImage(l)
		if err != nil {
			t.Close()
			return nil, err
		}
		t = append(t, img)
	}
	return t, nil
}

func (c *LayerCache) openLayerImage(layer string) (*erofs.Image, error) {
	if _, ok := c.HasLayer(layer); !ok {
		return nil, fmt.Errorf("oci: the cache does not hold layer %s of the image: %w", layer, ErrNotCached)
	}
	f, err := c.openVerifiedLayer(normalizeDigestHex(layer))
	if err != nil {
		return nil, err
	}
	img, err := erofs.OpenImage(f)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("oci: open layer %s of the image: %w", layer, err)
	}
	return img, nil
}

func (t baseTree) Close() {
	for _, img := range t {
		img.Close()
	}
}

// treeNode is one file in one layer.
type treeNode struct {
	img *erofs.Image
	erofs.Inode
}

// folder returns the owner, the mode, and the time of the folder name, or nil when the image does not have
// it. It gives an error when name is a link or a file.
func (t baseTree) folder(name string) (*tar.Header, error) {
	nodes := make([]treeNode, 0, len(t))
	for _, img := range t {
		root, err := img.Inode(img.RootNid())
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, treeNode{img, root})
	}
	for part := range strings.SplitSeq(name, "/") {
		var err error
		if nodes, err = childNodes(nodes, part); err != nil || len(nodes) == 0 {
			return nil, err
		}
	}
	top := &nodes[0]
	if top.IsSymlink() {
		target, err := top.Readlink()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("the image has a link from %s to %s, and a folder in its place hides the target", name, target)
	}
	if !top.IsDir() {
		return nil, fmt.Errorf("the image has the file %s, and a folder cannot replace it", name)
	}
	return &tar.Header{
		Mode: int64(top.Mode() & 0o7777), Uid: int(top.UID()), Gid: int(top.GID()),
		ModTime: time.Unix(int64(top.Mtime()), int64(top.MtimeNsec())),
	}, nil
}

// childNodes returns the nodes that make up the child name of a folder, which has the node of each layer in
// dirs. The first node decides the type and the owner.
func childNodes(dirs []treeNode, name string) ([]treeNode, error) {
	var out []treeNode
	for i := range dirs {
		n, err := dirs[i].child(name)
		if err != nil {
			return nil, err
		}
		if n == nil {
			continue
		}
		if major, minor := n.Rdev(); n.IsCharDev() && major == 0 && minor == 0 {
			break // a whiteout
		}
		if len(out) > 0 && !n.IsDir() {
			break
		}
		out = append(out, *n)
		if v, err := n.GetXattr(OpaqueXattrName); err == nil && string(v) == opaqueXattrValue {
			break // it hides the lower layers
		}
	}
	return out, nil
}

// child returns the file name of the folder n, or nil when it does not exist.
func (n *treeNode) child(name string) (*treeNode, error) {
	var nid uint64
	found := false
	err := n.IterDirents(func(entry string, _ uint8, id uint64) error {
		if entry == name {
			nid, found = id, true
		}
		return nil
	})
	if err != nil || !found {
		return nil, err
	}
	ino, err := n.img.Inode(nid)
	if err != nil {
		return nil, err
	}
	return &treeNode{n.img, ino}, nil
}
