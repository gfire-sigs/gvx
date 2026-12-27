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

package hostfs

import (
	"errors"
	"io/fs"
	"os"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

type openTargetKind uint8

const (
	openTargetNone openTargetKind = iota
	openTargetPath
	openTargetTmp
	openTargetSavedTmp
)

type hostOpenTarget struct {
	kind openTargetKind
	rel  string
}

// openTarget resolves a live workspace path for i under fs.ancestryMu. It
// returns only a path string so callers never hold an unpinned dentry or
// acquire fs.mu.
func (i *inode) openTarget(preferred *dentry) hostOpenTarget {
	i.fs.ancestryMu.RLock()
	defer i.fs.ancestryMu.RUnlock()
	if i.unlinked.Load() {
		if t := i.tmp; t != nil && t.named() {
			return hostOpenTarget{
				kind: openTargetTmp,
				rel:  joinRelPath(t.parent.relPath, t.leaf),
			}
		}
		if i.savedTmpRel != "" {
			return hostOpenTarget{
				kind: openTargetSavedTmp,
				rel:  i.savedTmpRel,
			}
		}
		return hostOpenTarget{kind: openTargetNone}
	}
	if preferred != nil && !preferred.dead {
		return hostOpenTarget{kind: openTargetPath, rel: preferred.relPath}
	}
	for _, d := range i.dentries {
		if !d.dead {
			return hostOpenTarget{kind: openTargetPath, rel: d.relPath}
		}
	}
	return hostOpenTarget{kind: openTargetNone}
}

// openHostTarget opens the host backing file of i using flags without taking
// fs.mu. When no path exists, it returns missingErr directly.
func (i *inode) openHostTarget(preferred *dentry, flags int, missingErr error) (*hostHandle, error) {
	ws := i.fs.ws
	if ws.single != "" {
		// Resolve the bound file by name so host editor replacements take effect.
		return ws.openSingle(flags)
	}
	target := i.openTarget(preferred)
	for range 4 {
		switch target.kind {
		case openTargetTmp, openTargetSavedTmp:
			h, err := ws.openEphemeralHandle(target.rel, flags)
			if err == nil {
				return h, nil
			}
			if target.kind == openTargetTmp && errors.Is(err, fs.ErrNotExist) {
				if next := i.openTarget(preferred); next != target {
					target = next
					continue
				}
			}
			return nil, err
		case openTargetPath:
			h, err := ws.openHandleWithAttr(target.rel, i.snapshot(), flags)
			if err == nil {
				return h, nil
			}
			i.invalidateMeta()
			h, err = ws.openHandle(target.rel, flags)
			if err == nil {
				return h, nil
			}
			if errors.Is(err, fs.ErrNotExist) {
				if next := i.openTarget(preferred); next != target {
					target = next
					continue
				}
			}
			return nil, err
		default:
			return nil, missingErr
		}
	}
	return nil, missingErr
}

// borrowOpenFDHandle returns an extra reference to a live host handle from a
// tracked open regularFD of i that satisfies writable. Callers must not hold
// MapsMu or DataMu; fs.openFDsMu is a leaf lock.
func (i *inode) borrowOpenFDHandle(writable bool, wantID hostID, matchID bool) (*hostHandle, hostID) {
	fsys := i.fs
	var candidates []*hostHandle
	fsys.openFDsMu.Lock()
	for fd := range fsys.openFDs {
		if fd.dentry.inode != i {
			continue
		}
		if writable {
			if fd.hostFlags != os.O_RDWR {
				continue
			}
		} else if fd.hostFlags != os.O_RDONLY && fd.hostFlags != os.O_RDWR {
			continue
		}
		if h := fd.hostHandle(); h != nil {
			h.incRef()
			candidates = append(candidates, h)
		}
	}
	fsys.openFDsMu.Unlock()

	var picked *hostHandle
	var pickedID hostID
	for _, h := range candidates {
		if picked == nil {
			if info, err := h.fstat(fsys.ws.host); err == nil && info.kind == hostKindRegular && (!matchID || info.id == wantID) {
				picked = h
				pickedID = info.id
				continue
			}
		}
		_ = h.decRef()
	}
	return picked, pickedID
}

// AddMapping implements memmap.Mappable.AddMapping. It shadows the method of
// the embedded cache.
//
// WHY: Overlay and mm.Fork call AddMapping without ConfigureMMap, and a racing
// RemoveMapping can drop the last handle first. This method checks and inserts
// the mapping atomically under MapsMu and DataMu so live mappings always have
// a handle. Dentry lifetime belongs to MappingIdentity and overlay references,
// not per-VMA refcounts, because mm splits and merges VMAs independently.
func (c *fileData) AddMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) error {
	var opened *hostHandle
	var openedID hostID
	defer func() {
		if opened != nil {
			_ = opened.decRef()
		}
	}()

	for {
		c.MapsMu.Lock()
		c.DataMu.Lock()
		var pendingErr error
		if opened != nil {
			if c.ino.fs.ws.SingleFile() && c.mh != nil && openedID != c.mhID {
				c.DataMu.Unlock()
				c.MapsMu.Unlock()
				return linuxerr.ENODEV
			}
			if err := c.attachLocked(opened, writable); err != nil {
				c.DataMu.Unlock()
				c.MapsMu.Unlock()
				return translateHostError(err)
			}
			_ = opened.decRef()
			opened = nil
			openedID = hostID{}
		} else {
			pendingErr = c.restorePendingLocked(writable)
		}
		if stale := c.takeStaleDirectLocked(); len(stale) > 0 {
			c.DataMu.Unlock()
			c.releaseStaleDirect(stale)
			c.DataMu.Lock()
		}
		if c.mh != nil && (!writable || c.mhWritable) {
			c.AddMappingLocked(ms, ar, offset, writable)
			c.DataMu.Unlock()
			c.MapsMu.Unlock()
			return nil
		}
		hasMH := c.mh != nil
		mhID := c.mhID
		c.DataMu.Unlock()
		c.MapsMu.Unlock()

		h, id, err := c.openMappingHandle(writable, hasMH, mhID)
		if err != nil {
			if pendingErr != nil {
				return translateHostError(pendingErr)
			}
			return err
		}
		opened = h
		openedID = id
	}
}

// CopyMapping implements memmap.Mappable.CopyMapping.
func (c *fileData) CopyMapping(ctx context.Context, ms memmap.MappingSpace, srcAR, dstAR hostarch.AddrRange, offset uint64, writable bool) error {
	return c.AddMapping(ctx, ms, dstAR, offset, writable)
}

var errNoMappingTarget = errors.New("hostfs: no live path for mapping reopen")

// openMappingHandle opens a fresh host handle outside MapsMu and DataMu.
// Callers may hold mm.mappingMu or overlay mapsMu, so Workspace.mu must never
// acquire mm.mappingMu, mm.activeMu, fileData.MapsMu, or vfs.mountMu.
func (c *fileData) openMappingHandle(writable, hasMH bool, mhID hostID) (*hostHandle, hostID, error) {
	flags := os.O_RDONLY
	if writable {
		flags = os.O_RDWR
	}
	ws := c.ino.fs.ws
	single := ws.SingleFile()
	_, wantID := c.ino.identity()

	h, err := c.ino.openHostTarget(nil, flags, errNoMappingTarget)
	if err == nil {
		info, statErr := h.fstat(ws.host)
		if statErr == nil && info.kind == hostKindRegular {
			if single {
				if !hasMH || info.id == mhID {
					return h, info.id, nil
				}
			} else if info.id == wantID && !c.ino.replacedBy(info) {
				return h, info.id, nil
			}
		}
		_ = h.decRef()
		if statErr != nil {
			err = statErr
		} else {
			err = errNoMappingTarget
		}
	}

	// Fall back to a live tracked regularFD when the path was unlinked,
	// chmodded, or replaced while ConfigureMMap raced with RemoveMapping.
	matchID := !single || hasMH
	targetID := wantID
	if single {
		targetID = mhID
	}
	if borrowed, borrowedID := c.ino.borrowOpenFDHandle(writable, targetID, matchID); borrowed != nil {
		return borrowed, borrowedID, nil
	}

	if errors.Is(err, errNoMappingTarget) {
		return nil, hostID{}, linuxerr.ENODEV
	}
	return nil, hostID{}, translateHostError(err)
}
