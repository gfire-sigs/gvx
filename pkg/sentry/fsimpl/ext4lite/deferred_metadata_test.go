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

package ext4lite

import (
	"errors"
	"fmt"
	"testing"
)

// shortMetadataJournal makes it possible to exceed the log with a few dozen
// inode-table blocks rather than allocating thousands of files.
const shortMetadataJournal = 24

type spacedMetadataNode struct {
	*node
	name string
}

// spacedMetadataNodes returns one inode from each of distinct table blocks.
// Ordinary linked files fill the intervening slots so the on-disk bitmaps
// and directory remain valid.
func spacedMetadataNodes(t *testing.T, v *volume, root *node) []spacedMetadataNode {
	t.Helper()
	nodes := make([]spacedMetadataNode, 0, shortMetadataJournal+1)
	var prev uint64
	for i := 0; len(nodes) < cap(nodes); i++ {
		name := fmt.Sprintf("file-%d", i)
		n := createChild(t, v, root, name, modeRegular|0o644)
		blk, _ := inodeLocation(n.ino)
		if len(nodes) == 0 || blk != prev {
			nodes = append(nodes, spacedMetadataNode{node: n, name: name})
			prev = blk
		} else {
			v.putNode(n)
		}
		if v.flushDue() {
			mustSync(t, v)
		}
	}
	return nodes
}

func shortenMetadataJournal(t *testing.T, v *volume) {
	t.Helper()
	mustSync(t, v)
	v.j.super.first = v.j.super.maxlen - shortMetadataJournal
	if err := v.resetLog(); err != nil {
		t.Fatal(err)
	}
}

func TestAtimeOnlyBatchesSurviveReferenceDrops(t *testing.T) {
	v, err := mountHostFile(newAuFile(nil), VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	nodes := spacedMetadataNodes(t, v, mustRoot(t, v))
	shortenMetadataJournal(t, v)
	for i, n := range nodes {
		n.touchAtime(tstamp{sec: 200, nsec: uint32(i)})
		v.putNode(n.node)
	}
	mustSync(t, v)
	for i, n := range nodes {
		file, err := v.loadNode(n.ino)
		if err != nil {
			t.Fatal(err)
		}
		if want := (tstamp{sec: 200, nsec: uint32(i)}); file.atime != want {
			t.Errorf("inode %d atime = %+v, want %+v", n.ino, file.atime, want)
		}
	}
}

func TestLastReferenceOrphanBatchesKeepChainOnRetry(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	nodes := spacedMetadataNodes(t, v, root)
	for _, n := range nodes {
		unlinkKeepRef(t, root, n.name, n.node)
	}
	shortenMetadataJournal(t, v)

	// Keep every fourth orphan open, so reclaiming the others must splice
	// the chain as well as remove its old head.
	for i, n := range nodes {
		if i%4 != 1 {
			v.putNode(n.node)
		}
	}
	first := v.j.seq
	journalSuper, _ := v.j.physBlock(0)
	f.failWrite = func(off int64, _ int) error {
		blk := uint64(off / blockSize)
		if v.j.seq != first && blk != journalSuper && v.j.holds(blk) {
			return errAuInjected
		}
		return nil
	}
	if err := v.sync(); !errors.Is(err, errAuInjected) {
		t.Fatalf("sync after one reclaim batch = %v, want injected failure", err)
	}
	remaining := checkDeferredOrphanChain(t, f.snapshot(), nodes)
	if len(remaining) == len(nodes) {
		t.Fatal("the first batch did not reclaim any orphans")
	}
	for i, n := range nodes {
		if i%4 == 1 && !remaining[n.ino] {
			t.Errorf("inode %d was reclaimed while still open", n.ino)
		}
	}

	f.failWrite = nil
	mustSync(t, v)
	remaining = checkDeferredOrphanChain(t, f.snapshot(), nodes)
	for i, n := range nodes {
		if want := i%4 == 1; remaining[n.ino] != want {
			t.Errorf("inode %d remains allocated = %t, want %t", n.ino, remaining[n.ino], want)
		}
	}
}

// checkDeferredOrphanChain checks the committed home images of the inode
// bitmap and orphan chain independently. Each epoch must leave exactly the
// allocated zero-link inodes on the chain.
func checkDeferredOrphanChain(t *testing.T, img *auPages, nodes []spacedMetadataNode) map[uint32]bool {
	t.Helper()
	var buf [blockSize]byte
	img.readAt(buf[:], superOffset)
	head := le.Uint32(buf[sbLastOrphan:])
	remaining := make(map[uint32]bool)
	for _, n := range nodes {
		group, bit := (n.ino-1)/inodesPerGroup, (n.ino-1)%inodesPerGroup
		img.readAt(buf[:], int64(inodeBitmapBlock(group))*blockSize)
		if buf[bit/8]&(1<<(bit%8)) != 0 {
			remaining[n.ino] = true
		}
	}
	seen := make(map[uint32]bool)
	for ino := head; ino != 0; {
		if !remaining[ino] || seen[ino] {
			t.Fatalf("orphan chain names a freed, unexpected, or repeated inode %d", ino)
		}
		seen[ino] = true
		blk, off := inodeLocation(ino)
		img.readAt(buf[:], int64(blk)*blockSize)
		if links := le.Uint16(buf[off+inLinks:]); links != 0 {
			t.Fatalf("orphan inode %d has %d links", ino, links)
		}
		ino = le.Uint32(buf[off+inDtime:])
	}
	if len(seen) != len(remaining) {
		t.Fatalf("orphan chain contains %d inodes for %d remaining allocations", len(seen), len(remaining))
	}
	return remaining
}
