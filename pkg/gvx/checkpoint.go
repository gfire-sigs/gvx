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

package gvx

import (
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4lite"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/rpcfs"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// ErrCheckpointExecActive reports that active exec sessions prevent checkpointing
// unless CheckpointOptions.Force is set.
var ErrCheckpointExecActive = errors.New("gvx: active exec sessions prevent checkpoint; pass Force to detach them")

// ErrCheckpointRPCFSActive is retained for API compatibility. Active rpcfs
// mounts no longer block checkpointing.
//
// Deprecated: Checkpoint now quiesces and records active rpcfs mounts.
var ErrCheckpointRPCFSActive = errors.New("gvx: unmount active rpcfs proxy mounts before checkpointing")

// ErrCheckpointNATTunnelActive reports that a relay of a net.dial tunnel or a
// published TCP connection still called into the guest Netstack when the
// checkpoint context ended. The checkpoint fails and restores the prior pause
// state of the guest.
var ErrCheckpointNATTunnelActive = errors.New("gvx: a guest TCP relay did not drain before the checkpoint context ended")

// ErrCheckpointPublishedUDPActive reports that a published UDP port still has
// an open session. The checkpoint drain ends guest TCP relays only, so the
// session relay still waits in a read on the guest Netstack. The checkpoint
// fails and restores the prior pause state of the guest. The session ends
// after net.udp.idle_timeout passes without a datagram.
var ErrCheckpointPublishedUDPActive = errors.New("gvx: a published UDP session is still open")

// ErrCheckpointEphemeralVolume reports that checkpointing rejects sandboxes
// started with an ephemeral ext4lite volume.
var ErrCheckpointEphemeralVolume = errors.New("gvx: sandboxes with ephemeral ext4lite volumes cannot be checkpointed")

// ErrCheckpointIOUringBusy reports that active io_uring state prevents a
// checkpoint save.
var ErrCheckpointIOUringBusy = errors.New("gvx: in-flight io_uring work prevents checkpoint")

// ErrPauseIOUringBusy reports that active io_uring state prevents Pause from
// stopping io_uring work.
var ErrPauseIOUringBusy = errors.New("gvx: in-flight io_uring work prevents pause")

// ErrCheckpointAndroidDevices reports that a sandbox with Config.AndroidDevices
// cannot be checkpointed or restored. The binder and ashmem devices have no
// save or restore code.
var ErrCheckpointAndroidDevices = errors.New("gvx: a sandbox with Android devices does not support checkpoint")

// checkAndroidCheckpointGuard refuses a checkpoint or a restore of a sandbox
// with Android devices.
func (s *Sandbox) checkAndroidCheckpointGuard() error {
	if s.cfg.AndroidDevices {
		return ErrCheckpointAndroidDevices
	}
	return nil
}

const (
	// CheckpointManifestVersion is the version for bundles without a NAT policy
	// or capped ext4lite volume mounts.
	CheckpointManifestVersion = 1

	// A runtime that cannot require an explicit policy must reject this bundle.
	checkpointManifestNATPolicyVersion = 2

	// checkpointManifestVolumeLimitVersion is the manifest version for bundles
	// with one or more size-capped persistent ext4lite volumes.
	checkpointManifestVolumeLimitVersion = 3

	// checkpointManifestIOUringVersion is the manifest version for bundles
	// saved with io_uring enabled.
	checkpointManifestIOUringVersion = 4

	checkpointManifestFileName  = "manifest.json"
	checkpointStateFileName     = "state.img"
	checkpointPagesMetaFileName = "pages.meta"
	checkpointPagesFileName     = "pages.img"
)

// CheckpointOptions configures a Sandbox.Checkpoint or CheckpointStream call.
type CheckpointOptions struct {
	// LeaveRunning resumes the sandbox after writing the checkpoint bundle when
	// true. When false, Checkpoint stops the sandbox after saving.
	LeaveRunning bool
	// Force detaches and kills any active control exec sessions before saving.
	Force bool
}

// AddrHoleEntry records one reserved guest virtual address range in a
// checkpoint manifest.
type AddrHoleEntry struct {
	Start uint64 `json:"start"`
	End   uint64 `json:"end"`
}

// ManifestVolumeLimit records the persistent ext4lite byte cap of a mount in a
// version 3 or newer checkpoint manifest.
type ManifestVolumeLimit struct {
	MaxBytes int64 `json:"max_bytes"`
}

// ManifestMount records one configured or runtime-attached mount in a
// checkpoint manifest.
type ManifestMount struct {
	Type            MountKind            `json:"type"`
	GuestPath       string               `json:"guest_path"`
	ReadOnly        bool                 `json:"read_only"`
	BackingReadOnly *bool                `json:"backing_read_only,omitempty"`
	Kind            string               `json:"kind,omitempty"`
	Dynamic         bool                 `json:"dynamic,omitempty"`
	Label           string               `json:"label,omitempty"`
	SingleFile      bool                 `json:"single_file,omitempty"`
	Ephemeral       bool                 `json:"ephemeral,omitempty"`
	NoAtime         bool                 `json:"noatime,omitempty"`
	Scratch         bool                 `json:"scratch,omitempty"`
	PermMode        HostPermMode         `json:"perm_mode,omitempty"`
	SymlinkMode     SymlinkMode          `json:"symlink_mode,omitempty"`
	VolumeLimit     *ManifestVolumeLimit `json:"volume_limit,omitempty"`
}

// CheckpointManifest describes the host and sandbox configuration of a saved
// checkpoint bundle in manifest.json.
type CheckpointManifest struct {
	Version           int             `json:"version"`
	GOOS              string          `json:"goos"`
	GOARCH            string          `json:"goarch"`
	Platform          string          `json:"platform"`
	Arch              string          `json:"arch"`
	UserAddressHoles  []AddrHoleEntry `json:"user_address_holes,omitempty"`
	LayerDigests      []string        `json:"layer_digests,omitempty"`
	RootVolume        bool            `json:"root_volume,omitempty"`
	Mounts            []ManifestMount `json:"mounts,omitempty"`
	NetMode           NetMode         `json:"net_mode"`
	NATPolicyRequired bool            `json:"nat_policy_required,omitempty"`
	IOUring           bool            `json:"io_uring,omitempty"`
	// Eth0 records the addresses, MTU, and routes that the guest set on eth0
	// in NAT and link modes. A restore applies them again. The field is absent
	// in other network modes and in bundles of older runtimes.
	Eth0 *netbackend.Eth0Config `json:"eth0,omitempty"`
	// ExtraLinks records the addresses, MTU, and routes of extra packet-link
	// NICs keyed by interface name in NAT mode.
	ExtraLinks map[string]netbackend.Eth0Config `json:"extra_links,omitempty"`
	// MemoryLimitBytes is the memory limit that the guard of the saving
	// sandbox enforced: the configured limit, or the RAM of the host without
	// one. A restore sizes the cap of the memory file from the larger of this
	// value and its own limit. The field is absent in bundles of older
	// runtimes.
	MemoryLimitBytes uint64    `json:"memory_limit_bytes,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

// MarshalJSON writes nat_policy_required explicitly for version 3 and newer
// manifests and omits io_uring for versions below 4.
func (m CheckpointManifest) MarshalJSON() ([]byte, error) {
	if m.Version < checkpointManifestVolumeLimitVersion {
		type legacyManifest CheckpointManifest
		cp := legacyManifest(m)
		cp.NATPolicyRequired = false
		cp.IOUring = false
		return json.Marshal(cp)
	}
	if m.Version < checkpointManifestIOUringVersion {
		m.IOUring = false
	}
	type modernManifest struct {
		Version           int                              `json:"version"`
		GOOS              string                           `json:"goos"`
		GOARCH            string                           `json:"goarch"`
		Platform          string                           `json:"platform"`
		Arch              string                           `json:"arch"`
		UserAddressHoles  []AddrHoleEntry                  `json:"user_address_holes,omitempty"`
		LayerDigests      []string                         `json:"layer_digests,omitempty"`
		RootVolume        bool                             `json:"root_volume,omitempty"`
		Mounts            []ManifestMount                  `json:"mounts,omitempty"`
		NetMode           NetMode                          `json:"net_mode"`
		NATPolicyRequired bool                             `json:"nat_policy_required"`
		IOUring           bool                             `json:"io_uring,omitempty"`
		Eth0              *netbackend.Eth0Config           `json:"eth0,omitempty"`
		ExtraLinks        map[string]netbackend.Eth0Config `json:"extra_links,omitempty"`
		MemoryLimitBytes  uint64                           `json:"memory_limit_bytes,omitempty"`
		CreatedAt         time.Time                        `json:"created_at"`
	}
	return json.Marshal(modernManifest(m))
}

type checkpointBundleFiles struct {
	dir       string
	manifest  *os.File
	state     *os.File
	pagesMeta *os.File
	pages     *os.File

	// afterSave runs after Kernel.SaveTo succeeds and before the manifest is
	// written. Tests set it to inject a post-save failure. Production code
	// leaves it nil.
	afterSave func() error

	// stateWriterOverride replaces the state.img writer passed to Kernel.SaveTo.
	// Tests set it to inject a SaveTo serialization failure. Production code
	// leaves it nil.
	stateWriterOverride io.Writer
}

func openCheckpointBundleFiles(dir string) (*checkpointBundleFiles, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("gvx: create checkpoint directory %q: %w", dir, err)
	}
	files := &checkpointBundleFiles{dir: dir}
	openWritable := func(name string) (*os.File, error) {
		p := filepath.Join(dir, name)
		f, err := openBundleFile(dir, name, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return nil, fmt.Errorf("gvx: pre-open checkpoint file %q: %w", p, err)
		}
		return f, nil
	}
	var err error
	if files.manifest, err = openWritable(checkpointManifestFileName); err != nil {
		_ = files.Close()
		return nil, err
	}
	if files.state, err = openWritable(checkpointStateFileName); err != nil {
		_ = files.Close()
		return nil, err
	}
	if files.pagesMeta, err = openWritable(checkpointPagesMetaFileName); err != nil {
		_ = files.Close()
		return nil, err
	}
	if files.pages, err = openWritable(checkpointPagesFileName); err != nil {
		_ = files.Close()
		return nil, err
	}
	return files, nil
}

func (f *checkpointBundleFiles) rewindAndTruncate() error {
	for _, file := range []*os.File{f.manifest, f.state, f.pagesMeta, f.pages} {
		if file == nil {
			return errors.New("gvx: checkpoint bundle file is closed")
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("gvx: seek checkpoint file %q: %w", file.Name(), err)
		}
		if err := file.Truncate(0); err != nil {
			return fmt.Errorf("gvx: truncate checkpoint file %q: %w", file.Name(), err)
		}
	}
	return nil
}

func (f *checkpointBundleFiles) syncAll() error {
	for _, file := range []*os.File{f.pages, f.pagesMeta, f.state, f.manifest} {
		if file == nil {
			continue
		}
		if err := file.Sync(); err != nil {
			return fmt.Errorf("gvx: sync checkpoint file %q: %w", file.Name(), err)
		}
	}
	return nil
}

func (f *checkpointBundleFiles) Close() error {
	if f == nil {
		return nil
	}
	var errs []error
	for _, ptr := range []**os.File{&f.manifest, &f.state, &f.pagesMeta, &f.pages} {
		if *ptr != nil {
			if err := (*ptr).Close(); err != nil && !errors.Is(err, os.ErrClosed) {
				errs = append(errs, err)
			}
			*ptr = nil
		}
	}
	return errors.Join(errs...)
}

// nopCloseWriter wraps an io.Writer so stateio writers flush buffered bytes on
// Close without closing the underlying pre-opened descriptor.
type nopCloseWriter struct {
	io.Writer
}

func (nopCloseWriter) Close() error {
	return nil
}

func platformAddrHoles(plat platform.Platform) []AddrHoleEntry {
	hp, ok := plat.(platform.AddressHolePlatform)
	if !ok || hp == nil {
		return nil
	}
	ranges := hp.UserAddressHoles()
	if len(ranges) == 0 {
		return nil
	}
	out := make([]AddrHoleEntry, len(ranges))
	for i, r := range ranges {
		out[i] = AddrHoleEntry{
			Start: uint64(r.Start),
			End:   uint64(r.End),
		}
	}
	return out
}

func sandboxManifestMounts(mounts []sandboxMount) []ManifestMount {
	if len(mounts) == 0 {
		return nil
	}
	out := make([]ManifestMount, len(mounts))
	for i, sm := range mounts {
		kind := "tmpfs"
		var (
			label           string
			backingReadOnly *bool
			volLimit        *ManifestVolumeLimit
		)
		switch sm.Kind {
		case MountBind:
			kind = "hostfs"
			label = cmp.Or(sm.hostPath, sm.HostPath)
		case MountVolume:
			if sm.volume != nil {
				kind = "ext4lite"
				label = cmp.Or(sm.VolumeName, sm.ImagePath)
				if !sm.Ephemeral && sm.SizeBytes > 0 {
					volLimit = &ManifestVolumeLimit{MaxBytes: sm.SizeBytes}
					ro := sm.backingReadOnly
					backingReadOnly = &ro
				}
			} else {
				kind = "hostfs"
				label = cmp.Or(sm.VolumeName, sm.hostPath)
			}
		case MountOverlay:
			if sm.ReadOnly && !sm.backingReadOnly {
				ro := sm.backingReadOnly
				backingReadOnly = &ro
			}
			if sm.workspace != nil {
				if sm.upperVolume != nil {
					kind = "overlay:hostfs:ext4lite"
				} else {
					kind = "overlay:hostfs:tmpfs"
				}
				label = cmp.Or(sm.hostPath, sm.HostPath)
			} else {
				if sm.upperVolume != nil {
					kind = "overlay:ext4lite"
				} else {
					kind = "overlay:tmpfs"
				}
				label = sm.Mount.volumeLabel()
			}
		}
		var permMode HostPermMode
		if sm.PermMode == HostPermHost {
			permMode = HostPermHost
		}
		var symlinkMode SymlinkMode
		if sm.SymlinkMode == SymlinkHost {
			symlinkMode = SymlinkHost
		}
		out[i] = ManifestMount{
			Type:            sm.Kind,
			GuestPath:       sm.GuestPath,
			ReadOnly:        sm.ReadOnly,
			BackingReadOnly: backingReadOnly,
			Kind:            kind,
			Dynamic:         sm.dynamic,
			Label:           label,
			Ephemeral:       sm.Ephemeral,
			NoAtime:         sm.NoAtime && sm.Kind == MountVolume && sm.volume != nil,
			Scratch:         sm.Scratch,
			PermMode:        permMode,
			SymlinkMode:     symlinkMode,
			VolumeLimit:     volLimit,
		}
	}
	return out
}

func (s *Sandbox) buildCheckpointManifest() CheckpointManifest {
	s.mu.Lock()
	arch := s.cfg.Architecture
	if arch == "" {
		arch = runtime.GOARCH
	}
	layerDigests := append([]string(nil), s.layerDigests...)
	hasRootVol := s.rootVolume != nil
	mounts := sandboxManifestMounts(s.mounts)
	netMode := s.cfg.NetworkMode
	plat := s.plat
	platName := s.platName
	s.mu.Unlock()
	natReq := s.natPolicy.RequiredOnRestore()
	hasVolumeLimit := false
	for _, mm := range mounts {
		if mm.VolumeLimit != nil {
			hasVolumeLimit = true
			break
		}
	}
	version := CheckpointManifestVersion
	natPolicyField := false
	ioUringField := false
	if s.cfg.IOUring.Enabled {
		version = checkpointManifestIOUringVersion
		natPolicyField = natReq
		ioUringField = true
	} else if hasVolumeLimit {
		version = checkpointManifestVolumeLimitVersion
		natPolicyField = natReq
	} else if natReq {
		version = checkpointManifestNATPolicyVersion
	}

	s.rpcMountsMu.Lock()
	if len(s.rpcMounts) > 0 {
		rpcEntries := make([]ManifestMount, 0, len(s.rpcMounts))
		for _, rm := range s.rpcMounts {
			rpcEntries = append(rpcEntries, ManifestMount{
				Type:       MountRPCFS,
				GuestPath:  rm.target,
				ReadOnly:   rm.readOnly,
				Kind:       rpcfs.Name,
				Dynamic:    true,
				Label:      rm.label,
				SingleFile: rm.singleFile,
			})
		}
		slices.SortFunc(rpcEntries, func(a, b ManifestMount) int {
			return cmp.Compare(a.GuestPath, b.GuestPath)
		})
		mounts = append(mounts, rpcEntries...)
	}
	s.rpcMountsMu.Unlock()
	return CheckpointManifest{
		Version:           version,
		GOOS:              runtime.GOOS,
		GOARCH:            runtime.GOARCH,
		Platform:          platName,
		Arch:              arch,
		UserAddressHoles:  platformAddrHoles(plat),
		LayerDigests:      layerDigests,
		RootVolume:        hasRootVol,
		Mounts:            mounts,
		NetMode:           netMode,
		NATPolicyRequired: natPolicyField,
		IOUring:           ioUringField,
		CreatedAt:         time.Now().UTC(),
	}
}

func (s *Sandbox) checkEphemeralCheckpointGuard() error {
	s.mu.Lock()
	ephemeral := s.hasEphemeralVolume
	s.mu.Unlock()
	if ephemeral {
		return ErrCheckpointEphemeralVolume
	}
	return nil
}

// syncAndVerifyCappedVolumes verifies each live capped ext4lite volume while k
// pauses tasks. It prunes unmounted entries and refreshes guest ReadOnly flags.
func (s *Sandbox) syncAndVerifyCappedVolumes(k *kernel.Kernel) error {
	s.mu.Lock()
	capped := append([]cappedVolumeBinding(nil), s.cappedVolumes...)
	s.mu.Unlock()
	if len(capped) == 0 {
		return nil
	}

	sctx := k.SupervisorContext()
	root, mntns, rootErr := s.guestRoot(sctx, k)
	if rootErr == nil {
		defer root.DecRef(sctx)
		defer mntns.DecRef(sctx)
	}
	vfsObj := k.VFS()
	creds := auth.NewRootCredentials(k.RootUserNamespace())
	sctxWithRoot := sctx
	if rootErr == nil {
		sctxWithRoot = withGuestVFS(sctx, root, mntns)
	}

	seenVols := make(map[*ext4lite.Volume]struct{}, len(capped))
	for _, cv := range capped {
		if cv.volume == nil {
			continue
		}
		if _, seen := seenVols[cv.volume]; seen {
			continue
		}
		seenVols[cv.volume] = struct{}{}

		uniqueID, live := cv.volume.LiveUniqueID()
		if !live {
			s.mu.Lock()
			s.mounts = slices.DeleteFunc(s.mounts, func(sm sandboxMount) bool {
				return sm.volume == cv.volume
			})
			s.mu.Unlock()
			continue
		}

		if rootErr != nil {
			return fmt.Errorf("gvx: inspect guest root for capped volume %q: %w", cmp.Or(uniqueID, cv.guestPath), rootErr)
		}

		s.mu.Lock()
		var candidatePaths []string
		for _, sm := range s.mounts {
			if sm.volume == cv.volume && sm.SizeBytes == cv.maxBytes {
				candidatePaths = append(candidatePaths, sm.GuestPath)
			}
		}
		s.mu.Unlock()

		liveAtUniqueID := false
		liveByPath := make(map[string]bool, len(candidatePaths))
		roByPath := make(map[string]bool, len(candidatePaths))
		for _, gp := range candidatePaths {
			pop := vfs.PathOperation{Root: root, Start: root, Path: makeFPath(gp), FollowFinalSymlink: false}
			vd, err := vfsObj.GetDentryAt(sctxWithRoot, creds, &pop, &vfs.GetDentryOptions{})
			if err != nil {
				continue
			}
			isMountRoot := vd.Dentry() == vd.Mount().Root() && ext4lite.FilesystemUsesVolume(vd.Mount().Filesystem(), cv.volume)
			liveRO := vd.Mount().ReadOnly()
			vd.DecRef(sctxWithRoot)
			if !isMountRoot {
				continue
			}
			liveByPath[gp] = true
			roByPath[gp] = liveRO
			if gp == uniqueID {
				liveAtUniqueID = true
			}
		}

		if !liveAtUniqueID {
			return fmt.Errorf("gvx: capped volume at %q was detached or overmounted while references remain open; close open descriptors before checkpointing", cmp.Or(uniqueID, cv.guestPath))
		}

		s.mu.Lock()
		pruned := s.mounts[:0]
		for _, sm := range s.mounts {
			if sm.volume == cv.volume {
				if !liveByPath[sm.GuestPath] {
					continue
				}
				sm.ReadOnly = roByPath[sm.GuestPath]
			}
			pruned = append(pruned, sm)
		}
		s.mounts = pruned
		s.mu.Unlock()
	}
	return nil
}

// inspectLiveVolumeNoAtime queries the live VFS NoATime flag for each mounted
// ext4lite volume in mounts. It skips entries that the guest unmounted or
// overmounted.
func (s *Sandbox) inspectLiveVolumeNoAtime(k *kernel.Kernel, mounts []sandboxMount) map[string]bool {
	if k == nil {
		return nil
	}
	hasExt4 := false
	for _, sm := range mounts {
		if sm.Kind == MountVolume && sm.volume != nil {
			hasExt4 = true
			break
		}
	}
	if !hasExt4 {
		return nil
	}
	sctx := k.SupervisorContext()
	root, mntns, err := s.guestRoot(sctx, k)
	if err != nil {
		return nil
	}
	defer root.DecRef(sctx)
	defer mntns.DecRef(sctx)
	sctxWithRoot := withGuestVFS(sctx, root, mntns)
	creds := auth.NewRootCredentials(k.RootUserNamespace())
	vfsObj := k.VFS()

	out := make(map[string]bool)
	for _, sm := range mounts {
		if sm.Kind != MountVolume || sm.volume == nil {
			continue
		}
		pop := vfs.PathOperation{Root: root, Start: root, Path: makeFPath(sm.GuestPath), FollowFinalSymlink: false}
		vd, err := vfsObj.GetDentryAt(sctxWithRoot, creds, &pop, &vfs.GetDentryOptions{})
		if err != nil {
			continue
		}
		isMountRoot := vd.Dentry() == vd.Mount().Root() && ext4lite.FilesystemUsesVolume(vd.Mount().Filesystem(), sm.volume)
		noAtime := vd.Mount().Options().Flags.NoATime
		vd.DecRef(sctxWithRoot)
		if isMountRoot {
			out[sm.GuestPath] = noAtime
		}
	}
	return out
}

// syncLiveVolumeMountFlags refreshes recorded NoAtime flags on live ext4lite
// volume mounts from the paused kernel VFS before writing manifest.json.
func (s *Sandbox) syncLiveVolumeMountFlags(k *kernel.Kernel) {
	s.mu.Lock()
	mounts := append([]sandboxMount(nil), s.mounts...)
	s.mu.Unlock()
	liveNoAtime := s.inspectLiveVolumeNoAtime(k, mounts)
	if len(liveNoAtime) == 0 {
		return
	}
	s.mu.Lock()
	for i := range s.mounts {
		if s.mounts[i].Kind == MountVolume && s.mounts[i].volume != nil {
			if noAtime, ok := liveNoAtime[s.mounts[i].GuestPath]; ok {
				s.mounts[i].NoAtime = noAtime
			}
		}
	}
	s.mu.Unlock()
}

// AcceptCheckpointConn accepts one connection from Config.ControlListener or
// Config.CheckpointListener.
func (s *Sandbox) AcceptCheckpointConn() (net.Conn, error) {
	s.mu.Lock()
	ln := s.controlListener()
	locked := s.lockdown.Applied
	s.mu.Unlock()
	if ln == nil {
		return nil, fmt.Errorf("%w: Config.CheckpointListener is nil", ErrInvalidConfig)
	}
	if locked {
		return hostlockdown.AcceptListener(ln)
	}
	return ln.Accept()
}

// quiesceRPCMounts returns the prefix the caller must resume, even on error.
// Share a single drain deadline across all attached RPC filesystems.
func quiesceRPCMounts(ctx context.Context, mounts []*rpcfs.Handle) ([]*rpcfs.Handle, error) {
	if len(mounts) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for i, m := range mounts {
		if err := m.QuiesceForSave(ctx); err != nil {
			return mounts[:i], fmt.Errorf("gvx: quiesce rpcfs mount: %w", err)
		}
	}
	return mounts, nil
}

// saveQuiescer pauses network backends and stdio readers during a checkpoint.
type saveQuiescer interface {
	QuiesceForSave()
	ResumeAfterSave() error
}

// addStdioQuiescer registers one stdin pump or TTY state so checkpoint saves
// serialize against the goroutine reading host input. The returned function
// removes the entry when stdio shuts down.
func (s *Sandbox) addStdioQuiescer(q saveQuiescer) func() {
	if q == nil {
		return func() {}
	}
	s.mu.Lock()
	s.stdioQuiescers = append(s.stdioQuiescers, q)
	s.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			for i, existing := range s.stdioQuiescers {
				if existing == q {
					last := len(s.stdioQuiescers) - 1
					s.stdioQuiescers[i] = s.stdioQuiescers[last]
					s.stdioQuiescers[last] = nil
					s.stdioQuiescers = s.stdioQuiescers[:last]
					break
				}
			}
			s.mu.Unlock()
		})
	}
}

// stdioSaveQuiescers snapshots the active host stdio readers of s.
func (s *Sandbox) stdioSaveQuiescers() []saveQuiescer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.stdioQuiescers) == 0 {
		return nil
	}
	out := make([]saveQuiescer, len(s.stdioQuiescers))
	copy(out, s.stdioQuiescers)
	return out
}

// saveKernelWithStdioQuiesce holds the save barrier on every active stdin pump
// and TTY reader across k.SaveTo and always lifts it before returning.
func (s *Sandbox) saveKernelWithStdioQuiesce(
	k *kernel.Kernel,
	kCtx gvcontext.Context,
	stateWriter io.WriteCloser,
	pagesMetaWriter io.WriteCloser,
	pagesWriter stateio.AsyncWriter,
	leaveRunning bool,
) error {
	stdioQuiescers := s.stdioSaveQuiescers()
	for _, q := range stdioQuiescers {
		q.QuiesceForSave()
	}
	defer func() {
		for _, q := range stdioQuiescers {
			_ = q.ResumeAfterSave()
		}
	}()
	return k.SaveTo(
		kCtx,
		stateWriter,
		pagesMetaWriter,
		pagesWriter,
		true,
		leaveRunning,
		nil,
		vfs.PrepareSaveOptions{ValidateMetadata: true},
		nil,
	)
}

// saveQuiescersLocked returns the network components of s that must stop
// during a checkpoint. s.mu must be held: Close clears these fields under it.
func (s *Sandbox) saveQuiescersLocked() []saveQuiescer {
	var out []saveQuiescer
	if s.wgEndpoint != nil {
		out = append(out, s.wgEndpoint)
	}
	if s.natForwarder != nil {
		out = append(out, s.natForwarder)
	}
	if s.portForwarder != nil {
		out = append(out, s.portForwarder)
	}
	if s.packetLink != nil {
		out = append(out, s.packetLink)
	}
	for _, pl := range s.extraLinks {
		out = append(out, pl)
	}
	return out
}

// guestNICCount returns the number of NICs of the guest root Netstack.
func (s *Sandbox) guestNICCount() int {
	s.mu.Lock()
	st := s.netStack
	s.mu.Unlock()
	if st == nil {
		return 0
	}
	return len(st.NICInfo())
}

// snapshotEth0 returns the eth0 settings of the guest in NAT or link mode, or
// nil in every other mode. The guest must be paused: a running guest can change
// them.
func (s *Sandbox) snapshotEth0() *netbackend.Eth0Config {
	if s.cfg.NetworkMode != NetModeNAT && s.cfg.NetworkMode != NetModeLink {
		return nil
	}
	s.mu.Lock()
	st := s.netStack
	s.mu.Unlock()
	cfg, ok := netbackend.SnapshotEth0Config(st)
	if !ok {
		return nil
	}
	return &cfg
}

// snapshotExtraLinks returns the saved settings of every extra packet-link NIC
// keyed by interface name in NAT mode. The guest must be paused.
func (s *Sandbox) snapshotExtraLinks() map[string]netbackend.Eth0Config {
	if s.cfg.NetworkMode != NetModeNAT {
		return nil
	}
	s.mu.Lock()
	st := s.netStack
	extra := slices.Clone(s.extraLinks)
	s.mu.Unlock()
	if st == nil || len(extra) == 0 {
		return nil
	}
	out := make(map[string]netbackend.Eth0Config, len(extra))
	for _, pl := range extra {
		if cfg, ok := netbackend.SnapshotNICConfig(st, pl.NICID()); ok {
			out[pl.NICName()] = cfg
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// hasOpenPublishedUDPSessions reports whether any published UDP port still
// has a live relay session. A checkpoint refuses while one is open. It copies
// the forwarder under s.mu: Close clears the field under the same lock.
func (s *Sandbox) hasOpenPublishedUDPSessions() bool {
	s.mu.Lock()
	pf := s.portForwarder
	s.mu.Unlock()
	return pf != nil && pf.HasOpenUDPSessions()
}

// Checkpoint saves the running sandbox state into the pre-opened bundle files
// under Config.CheckpointDir. When opts.LeaveRunning is true, Checkpoint
// resumes the sandbox after writing the bundle. When opts.LeaveRunning is
// false, Checkpoint stops the guest kernel so Run returns cleanly.
func (s *Sandbox) Checkpoint(ctx context.Context, opts CheckpointOptions) (retErr error) {
	if err := s.checkEphemeralCheckpointGuard(); err != nil {
		return err
	}
	if err := s.checkExtensionCheckpointGuard(); err != nil {
		return err
	}
	if err := s.checkAndroidCheckpointGuard(); err != nil {
		return err
	}
	// Wait for kernel startup before acquiring s.opMu/s.ckptMu to avoid AB-BA
	// deadlocks with executeActiveKernel.
	s.mu.Lock()
	closing := s.closing || s.closed || s.stopping || s.streamAbort.Load()
	files := s.ckptFiles
	readyCh := s.kernelReady
	doneCh := s.runDone
	s.mu.Unlock()

	if closing {
		return ErrSandboxClosing
	}
	if files == nil {
		return fmt.Errorf("%w: Config.CheckpointDir must be set before New or Restore", ErrInvalidConfig)
	}
	if readyCh == nil {
		return errors.New("gvx: sandbox is not initialized for checkpoint")
	}

	select {
	case <-readyCh:
	case <-doneCh:
		if s.streamAbort.Load() {
			return ErrSandboxClosing
		}
		return errors.New("gvx: sandbox exited before Checkpoint started")
	case <-ctx.Done():
		return ctx.Err()
	}

	s.opMu.Lock()
	opLocked := true
	defer func() {
		if opLocked {
			s.opMu.Unlock()
		}
	}()
	s.ckptMu.Lock()
	ckptLocked := true
	defer func() {
		if ckptLocked {
			s.ckptMu.Unlock()
		}
	}()

	if err := s.checkEphemeralCheckpointGuard(); err != nil {
		return err
	}
	if err := s.checkExtensionCheckpointGuard(); err != nil {
		return err
	}
	if err := s.checkAndroidCheckpointGuard(); err != nil {
		return err
	}

	s.mu.Lock()
	closing = s.closing || s.closed || s.stopping || s.streamAbort.Load()
	files = s.ckptFiles
	k := s.activeKernel
	dog := s.activeWatchdog
	quiescers := s.saveQuiescersLocked()
	alreadyPaused := s.userPaused
	alreadyQuiesced := s.userPauseQuiesced
	ioUringPaused := s.userPauseIOUring
	s.mu.Unlock()
	if closing {
		return ErrSandboxClosing
	}
	if files == nil {
		return fmt.Errorf("%w: Config.CheckpointDir must be set before New or Restore", ErrInvalidConfig)
	}
	if k == nil {
		return errors.New("gvx: sandbox is not running")
	}
	rpcQuiescers := s.rpcSaveQuiescers()
	if s.activeExecCount() > 0 {
		if !opts.Force {
			return ErrCheckpointExecActive
		}
		if alreadyPaused {
			return fmt.Errorf("%w: cannot force-stop exec sessions while sandbox is paused", ErrCheckpointExecActive)
		}
		if err := s.forceStopExecSessions(ctx, k); err != nil {
			return err
		}
	}

	// Phase 1 of two-phase io_uring quiesce runs before Kernel.Pause so the
	// guest does not stall for the full timeout when a worker blocks in a
	// non-interruptible host call (C-2).
	// A Pause already quiesced io_uring and keeps it quiesced until Unpause.
	ioUringQuiescedHere := false
	if k.IOUringEnabled && !ioUringPaused {
		if err := iouring.PreQuiesceForSave(ctx, k, 5*time.Second); err != nil {
			if errors.Is(err, iouring.ErrBusy) {
				return ErrCheckpointIOUringBusy
			}
			return fmt.Errorf("gvx: pre-quiesce io_uring for checkpoint: %w", err)
		}
		ioUringQuiescedHere = true
	}

	if !alreadyPaused {
		if dog != nil {
			dog.Stop()
		}
		k.Pause()
	}
	// Invariant: from here until the guest is resumed or killed, every
	// return path restores the exact prior pause/quiesce/watchdog state.
	paused := true
	kCtx := k.SupervisorContext()
	nicsBefore := s.guestNICCount()
	quiescedHere := false
	var pausedRPC []*rpcfs.Handle
	guestTCPDrained := false
	defer func() {
		if !paused {
			return
		}
		k.BeforeResume(kCtx)
		if retErr != nil && !opts.LeaveRunning && s.guestNICCount() < nicsBefore {
			retErr = errors.Join(retErr, errors.New("gvx: the failed checkpoint removed the guest network configuration, so the guest was stopped"))
			k.Kill(linux.WaitStatusTerminationSignal(linux.SIGKILL))
			s.mu.Lock()
			s.userPaused = false
			s.userPauseQuiesced = false
			s.userPauseIOUring = false
			s.mu.Unlock()
			alreadyPaused = false
			// Resume io_uring and network backends that Pause quiesced before
			// the killed kernel unpauses.
			if alreadyQuiesced {
				quiescedHere = true
			}
			if ioUringPaused {
				ioUringQuiescedHere = true
			}
		}
		// Resume in the reverse of the quiesce order (C-8): the guest TCP
		// drain, rpcfs mounts, then the network backends, then io_uring.
		if guestTCPDrained {
			guestTCPDrained = false
			s.guestTCP.Resume()
		}
		for _, q := range pausedRPC {
			if err := q.ResumeAfterSave(); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("gvx: resume rpcfs mount after checkpoint: %w", err))
			}
		}
		if quiescedHere {
			for _, q := range quiescers {
				if err := q.ResumeAfterSave(); err != nil {
					retErr = errors.Join(retErr, fmt.Errorf("gvx: resume network backend after checkpoint: %w", err))
				}
			}
		}
		if ioUringQuiescedHere {
			iouring.ResumeAfterSave(k)
		}
		if !alreadyPaused {
			if dog != nil {
				dog.Start()
			}
			k.Unpause()
		}
		k.OnCheckpointAttempt(retErr)
	}()
	if err := k.ReceiveTaskStatesChecked(); err != nil {
		return fmt.Errorf("gvx: capture task states for checkpoint: %w", err)
	}
	// Quiesce order requirement (C-8): io_uring quiesce MUST run strictly
	// before network and rpcfs quiescers so any in-flight io_uring socket or
	// rpcfs operation drains before those backends pause.
	if ioUringQuiescedHere {
		if err := iouring.QuiesceForSave(ctx, k, 500*time.Millisecond); err != nil {
			ioUringQuiescedHere = false
			if errors.Is(err, iouring.ErrBusy) {
				return ErrCheckpointIOUringBusy
			}
			return fmt.Errorf("gvx: quiesce io_uring for checkpoint: %w", err)
		}
	}
	if err := s.syncAndVerifyCappedVolumes(k); err != nil {
		return err
	}
	s.syncLiveVolumeMountFlags(k)

	if !alreadyQuiesced {
		for _, q := range quiescers {
			q.QuiesceForSave()
		}
		quiescedHere = true
	}
	if s.hasOpenPublishedUDPSessions() {
		return ErrCheckpointPublishedUDPActive
	}
	pausedRPC, retErr = quiesceRPCMounts(ctx, rpcQuiescers)
	if retErr != nil {
		return retErr
	}
	s.drainDialedUnixConnsForSave()
	if err := s.guestTCP.Drain(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrCheckpointNATTunnelActive, err)
	}
	guestTCPDrained = true
	if err := files.rewindAndTruncate(); err != nil {
		return err
	}
	eth0 := s.snapshotEth0()
	extraLinks := s.snapshotExtraLinks()

	var stateSink io.Writer = files.state
	if files.stateWriterOverride != nil {
		stateSink = files.stateWriterOverride
	}
	stateWriter := stateio.NewBufioWriteCloser(nopCloseWriter{stateSink})
	pagesMetaWriter := stateio.NewBufioWriteCloser(nopCloseWriter{files.pagesMeta})
	pagesWriter := stateio.NewIOWriter(nopCloseWriter{files.pages}, 256<<10, 64, 4)

	if saveErr := s.saveKernelWithStdioQuiesce(
		k,
		kCtx,
		stateWriter,
		pagesMetaWriter,
		pagesWriter,
		opts.LeaveRunning,
	); saveErr != nil {
		return fmt.Errorf("gvx: save kernel state: %w", saveErr)
	}

	if files.afterSave != nil {
		if err := files.afterSave(); err != nil {
			return fmt.Errorf("gvx: after checkpoint save: %w", err)
		}
	}
	manifest := s.buildCheckpointManifest()
	manifest.Eth0 = eth0
	manifest.ExtraLinks = extraLinks
	hostRAM, _ := hostMemory()
	s.mu.Lock()
	curTune := s.cfg.Tuning
	s.mu.Unlock()
	manifest.MemoryLimitBytes, _ = effectiveMemoryLimit(s.liveMemoryBytes.Load(), hostRAM, curTune)
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("gvx: marshal checkpoint manifest: %w", err)
	}
	manifestBytes = append(manifestBytes, '\n')
	if _, err := files.manifest.Write(manifestBytes); err != nil {
		return fmt.Errorf("gvx: write checkpoint manifest: %w", err)
	}
	if err := files.syncAll(); err != nil {
		return err
	}

	s.emitEvent("lifecycle", "checkpoint", map[string]string{
		"leave_running": fmt.Sprintf("%t", opts.LeaveRunning),
	})

	if opts.LeaveRunning {
		// The deferred rollback restores the pre-checkpoint running or paused state
		// and reports this attempt via OnCheckpointAttempt. Reserve Kernel.SaveStatus
		// for checkpoints that terminate the run.
		return nil
	}

	paused = false
	guestTCPDrained = false
	s.detachRPCMountsForStop()
	s.checkpointStopped.Store(true)
	s.mu.Lock()
	s.userPaused = false
	s.userPauseQuiesced = false
	s.userPauseIOUring = false
	s.mu.Unlock()
	k.SetSaveSuccess(false)
	k.Kill(linux.WaitStatusExit(0))
	if dog != nil {
		dog.Start()
	}
	k.Unpause()
	k.OnCheckpointAttempt(nil)
	s.clearActiveKernel()
	ckptLocked = false
	s.ckptMu.Unlock()
	opLocked = false
	s.opMu.Unlock()
	select {
	case <-doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

const checkpointTarChunkSize = 256 << 10

type abortableWriter struct {
	dst   io.Writer
	abort *atomic.Bool
}

func (w abortableWriter) Write(p []byte) (int, error) {
	if w.abort != nil && w.abort.Load() {
		return 0, ErrSandboxClosing
	}
	if len(p) <= checkpointTarChunkSize {
		return w.dst.Write(p)
	}
	total := 0
	for len(p) > 0 {
		if w.abort != nil && w.abort.Load() {
			return total, ErrSandboxClosing
		}
		chunk := p
		if len(chunk) > checkpointTarChunkSize {
			chunk = chunk[:checkpointTarChunkSize]
		}
		n, err := w.dst.Write(chunk)
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
		p = p[n:]
	}
	return total, nil
}

// CheckpointStream captures a complete checkpoint bundle in memory (manifest.json,
// state.img, pages.meta, pages.img) without opening host files under lockdown,
// then writes it as a tar archive to dst.
func (s *Sandbox) CheckpointStream(ctx context.Context, opts CheckpointOptions, dst io.Writer) error {
	return s.checkpointStreamRun(ctx, opts, func(manifestBytes []byte, state, pagesMeta, pages *chunkFile) error {
		return writeCheckpointTar(dst, &s.streamAbort, manifestBytes, state, pagesMeta, pages)
	})
}

func writeCheckpointTar(dst io.Writer, abort *atomic.Bool, manifestBytes []byte, state, pagesMeta, pages *chunkFile) error {
	tw := tar.NewWriter(abortableWriter{dst: dst, abort: abort})
	now := time.Now().UTC()
	entries := []struct {
		name string
		size int64
		data io.WriterTo
	}{
		{checkpointManifestFileName, int64(len(manifestBytes)), bytes.NewReader(manifestBytes)},
		{checkpointStateFileName, state.Len(), state},
		{checkpointPagesMetaFileName, pagesMeta.Len(), pagesMeta},
		{checkpointPagesFileName, pages.Len(), pages},
	}
	for _, entry := range entries {
		if abort != nil && abort.Load() {
			return fmt.Errorf("gvx: write tar header %s: %w", entry.name, ErrSandboxClosing)
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:    entry.name,
			Mode:    0o600,
			Size:    entry.size,
			ModTime: now,
		}); err != nil {
			return fmt.Errorf("gvx: write tar header %s: %w", entry.name, err)
		}
		if _, err := entry.data.WriteTo(tw); err != nil {
			return fmt.Errorf("gvx: write tar body %s: %w", entry.name, err)
		}
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("gvx: close checkpoint tar stream: %w", err)
	}
	return nil
}

// checkpointStreamRun captures the in-memory checkpoint bundle and invokes
// streamFn. When opts.LeaveRunning is true, the guest resumes before streamFn
// transfers bytes. When opts.LeaveRunning is false, the guest remains paused
// until streamFn completes so Sandbox.Run does not exit and close the control
// server mid-transfer.
func (s *Sandbox) checkpointStreamRun(
	ctx context.Context,
	opts CheckpointOptions,
	streamFn func(manifestBytes []byte, state, pagesMeta, pages *chunkFile) error,
) (retErr error) {
	if err := s.checkEphemeralCheckpointGuard(); err != nil {
		return err
	}
	if err := s.checkExtensionCheckpointGuard(); err != nil {
		return err
	}
	if err := s.checkAndroidCheckpointGuard(); err != nil {
		return err
	}
	// Wait for kernel startup before acquiring s.opMu/s.ckptMu to avoid AB-BA
	// deadlocks with executeActiveKernel.
	s.mu.Lock()
	closing := s.closing || s.closed || s.stopping || s.streamAbort.Load()
	readyCh := s.kernelReady
	doneCh := s.runDone
	s.mu.Unlock()
	if closing {
		return ErrSandboxClosing
	}
	if readyCh == nil {
		return errors.New("gvx: sandbox is not initialized for checkpoint")
	}

	select {
	case <-readyCh:
	case <-doneCh:
		if s.streamAbort.Load() {
			return ErrSandboxClosing
		}
		return errors.New("gvx: sandbox exited before Checkpoint started")
	case <-ctx.Done():
		return ctx.Err()
	}

	s.opMu.Lock()
	opLocked := true
	defer func() {
		if opLocked {
			s.opMu.Unlock()
		}
	}()
	s.ckptMu.Lock()
	ckptLocked := true
	defer func() {
		if ckptLocked {
			s.ckptMu.Unlock()
		}
	}()

	if err := s.checkEphemeralCheckpointGuard(); err != nil {
		return err
	}
	if err := s.checkExtensionCheckpointGuard(); err != nil {
		return err
	}
	if err := s.checkAndroidCheckpointGuard(); err != nil {
		return err
	}

	s.mu.Lock()
	closing = s.closing || s.closed || s.stopping || s.streamAbort.Load()
	k := s.activeKernel
	dog := s.activeWatchdog
	quiescers := s.saveQuiescersLocked()
	alreadyPaused := s.userPaused
	alreadyQuiesced := s.userPauseQuiesced
	ioUringPaused := s.userPauseIOUring
	s.mu.Unlock()
	if closing {
		return ErrSandboxClosing
	}
	if k == nil {
		return errors.New("gvx: sandbox is not running")
	}
	rpcQuiescers := s.rpcSaveQuiescers()
	if s.activeExecCount() > 0 {
		if !opts.Force {
			return ErrCheckpointExecActive
		}
		if alreadyPaused {
			return fmt.Errorf("%w: cannot force-stop exec sessions while sandbox is paused", ErrCheckpointExecActive)
		}
		if err := s.forceStopExecSessions(ctx, k); err != nil {
			return err
		}
	}

	// Phase 1 of two-phase io_uring quiesce runs before Kernel.Pause (C-2).
	// A Pause already quiesced io_uring and keeps it quiesced until Unpause.
	ioUringQuiescedHere := false
	if k.IOUringEnabled && !ioUringPaused {
		if err := iouring.PreQuiesceForSave(ctx, k, 5*time.Second); err != nil {
			if errors.Is(err, iouring.ErrBusy) {
				return ErrCheckpointIOUringBusy
			}
			return fmt.Errorf("gvx: pre-quiesce io_uring for checkpoint: %w", err)
		}
		ioUringQuiescedHere = true
	}

	if !alreadyPaused {
		if dog != nil {
			dog.Stop()
		}
		k.Pause()
	}
	paused := true
	kCtx := k.SupervisorContext()
	nicsBefore := s.guestNICCount()
	quiescedHere := false
	var pausedRPC []*rpcfs.Handle
	guestTCPDrained := false
	resumeOrRestore := func(err error) error {
		if !paused {
			return err
		}
		paused = false
		k.BeforeResume(kCtx)
		if err != nil && !opts.LeaveRunning && s.guestNICCount() < nicsBefore {
			err = errors.Join(err, errors.New("gvx: the failed checkpoint removed the guest network configuration, so the guest was stopped"))
			k.Kill(linux.WaitStatusTerminationSignal(linux.SIGKILL))
			s.mu.Lock()
			s.userPaused = false
			s.userPauseQuiesced = false
			s.userPauseIOUring = false
			s.mu.Unlock()
			alreadyPaused = false
			// Resume io_uring and network backends that Pause quiesced before
			// the killed kernel unpauses.
			if alreadyQuiesced {
				quiescedHere = true
			}
			if ioUringPaused {
				ioUringQuiescedHere = true
			}
		}
		// Resume in the reverse of the quiesce order (C-8): the guest TCP
		// drain, rpcfs mounts, then the network backends, then io_uring.
		if guestTCPDrained {
			guestTCPDrained = false
			s.guestTCP.Resume()
		}
		for _, q := range pausedRPC {
			if rErr := q.ResumeAfterSave(); rErr != nil {
				err = errors.Join(err, fmt.Errorf("gvx: resume rpcfs mount after checkpoint: %w", rErr))
			}
		}
		if quiescedHere {
			for _, q := range quiescers {
				if rErr := q.ResumeAfterSave(); rErr != nil {
					err = errors.Join(err, fmt.Errorf("gvx: resume network backend after checkpoint: %w", rErr))
				}
			}
		}
		if ioUringQuiescedHere {
			iouring.ResumeAfterSave(k)
		}
		if !alreadyPaused {
			if dog != nil {
				dog.Start()
			}
			k.Unpause()
		}
		k.OnCheckpointAttempt(err)
		return err
	}
	defer func() {
		if paused {
			retErr = resumeOrRestore(retErr)
		}
	}()

	if err := k.ReceiveTaskStatesChecked(); err != nil {
		return fmt.Errorf("gvx: capture task states for checkpoint: %w", err)
	}
	// Quiesce order requirement (C-8): io_uring quiesce MUST run strictly
	// before network and rpcfs quiescers.
	if ioUringQuiescedHere {
		if err := iouring.QuiesceForSave(ctx, k, 500*time.Millisecond); err != nil {
			ioUringQuiescedHere = false
			if errors.Is(err, iouring.ErrBusy) {
				return ErrCheckpointIOUringBusy
			}
			return fmt.Errorf("gvx: quiesce io_uring for checkpoint: %w", err)
		}
	}
	if err := s.syncAndVerifyCappedVolumes(k); err != nil {
		return err
	}
	s.syncLiveVolumeMountFlags(k)
	if !alreadyQuiesced {
		for _, q := range quiescers {
			q.QuiesceForSave()
		}
		quiescedHere = true
	}
	if s.hasOpenPublishedUDPSessions() {
		return ErrCheckpointPublishedUDPActive
	}
	pausedRPC, retErr = quiesceRPCMounts(ctx, rpcQuiescers)
	if retErr != nil {
		return retErr
	}
	s.drainDialedUnixConnsForSave()
	if err := s.guestTCP.Drain(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrCheckpointNATTunnelActive, err)
	}
	guestTCPDrained = true
	eth0 := s.snapshotEth0()
	extraLinks := s.snapshotExtraLinks()

	// Each file has one writer, and every writer has ended when
	// saveKernelWithStdioQuiesce returns, so streamFn reads the files without a lock.
	var stateBuf, pagesMetaBuf, pagesBuf chunkFile
	stateWriter := stateio.NewBufioWriteCloser(&stateBuf)
	pagesMetaWriter := stateio.NewBufioWriteCloser(&pagesMetaBuf)
	pagesWriter := stateio.NewIOWriter(&pagesBuf, 256<<10, 64, 4)

	if saveErr := s.saveKernelWithStdioQuiesce(
		k,
		kCtx,
		stateWriter,
		pagesMetaWriter,
		pagesWriter,
		opts.LeaveRunning,
	); saveErr != nil {
		return fmt.Errorf("gvx: save kernel state: %w", saveErr)
	}

	manifest := s.buildCheckpointManifest()
	manifest.Eth0 = eth0
	manifest.ExtraLinks = extraLinks
	hostRAM, _ := hostMemory()
	s.mu.Lock()
	curTune := s.cfg.Tuning
	s.mu.Unlock()
	manifest.MemoryLimitBytes, _ = effectiveMemoryLimit(s.liveMemoryBytes.Load(), hostRAM, curTune)
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("gvx: marshal checkpoint manifest: %w", err)
	}
	manifestBytes = append(manifestBytes, '\n')

	s.emitEvent("lifecycle", "checkpoint", map[string]string{
		"leave_running": fmt.Sprintf("%t", opts.LeaveRunning),
		"stream":        "true",
	})

	if opts.LeaveRunning {
		// Reserve first-write-wins Kernel.SaveStatus for checkpoints that end
		// the run; resumeOrRestore reports this attempt via OnCheckpointAttempt.
		if err := resumeOrRestore(nil); err != nil {
			return err
		}
		ckptLocked = false
		s.ckptMu.Unlock()
		opLocked = false
		s.opMu.Unlock()
		return streamFn(manifestBytes, &stateBuf, &pagesMetaBuf, &pagesBuf)
	}

	// Keep the sandbox paused until the caller finishes streaming the bundle so
	// Run() cannot exit and close the control server mid-transfer.
	streamErr := streamFn(manifestBytes, &stateBuf, &pagesMetaBuf, &pagesBuf)

	paused = false
	guestTCPDrained = false
	s.detachRPCMountsForStop()
	s.mu.Lock()
	s.userPaused = false
	s.userPauseQuiesced = false
	s.userPauseIOUring = false
	s.mu.Unlock()
	if streamErr == nil {
		s.checkpointStopped.Store(true)
		k.SetSaveSuccess(false)
		k.Kill(linux.WaitStatusExit(0))
	} else {
		k.SetSaveError(streamErr)
		k.Kill(linux.WaitStatusTerminationSignal(linux.SIGKILL))
	}
	if dog != nil {
		dog.Start()
	}
	k.Unpause()
	k.OnCheckpointAttempt(streamErr)
	s.clearActiveKernel()
	ckptLocked = false
	s.ckptMu.Unlock()
	opLocked = false
	s.opMu.Unlock()

	if streamErr != nil {
		return streamErr
	}
	select {
	case <-doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
