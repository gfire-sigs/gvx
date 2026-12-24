//go:build linux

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

package boot

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/devices/tpuproxy/vfio"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/state"
)

const (
	tpuDeviceRemapIDsKey = "tpu-device-remap-ids"
	googleVendorID       = "0x1ae0"
)

// setTPUDeviceRemapMetadata records the set of accessible TPUs for remapping
// after restore.
func (l *Loader) setTPUDeviceRemapMetadata(saveOpts *state.SaveOpts) error {
	guestByHost := vfio.GuestGroupByHostGroup(l.k.VFS())
	if len(guestByHost) == 0 && !vfio.AnyDevicesOpen(l.k.VFS()) {
		return nil
	}
	ctx := l.k.SupervisorContext()
	ids, err := getTPUDeviceRemapIDs(ctx, l.k, l.GetContainerSpecs(), guestByHost)
	if err != nil {
		return fmt.Errorf("failed to get TPU device IDs: %w", err)
	}
	idsJSON, err := json.Marshal(ids)
	if err != nil {
		return fmt.Errorf("failed to marshal TPU device IDs: %w", err)
	}
	saveOpts.Metadata[tpuDeviceRemapIDsKey] = string(idsJSON)
	if log.IsLogging(log.Debug) {
		log.Debugf("Saving %d TPU devices:", len(ids))
		for _, id := range ids {
			log.Debugf("%+v", id)
		}
	}
	return nil
}

// +checklocks:l.mu
func (r *restorer) prepareTPURestoreContextLocked(ctx context.Context, l *Loader) (context.Context, error) {
	if idsJSON, ok := r.metadata[tpuDeviceRemapIDsKey]; ok {
		var oldIDs []vfio.TPUDeviceRemapID
		if err := json.Unmarshal([]byte(idsJSON), &oldIDs); err != nil {
			return ctx, fmt.Errorf("failed to unmarshal checkpointed TPU device IDs: %w", err)
		}
		newIDs, err := getTPUDeviceRemapIDs(ctx, l.k, l.containerSpecs, nil)
		if err != nil {
			return ctx, fmt.Errorf("failed to get TPU device IDs: %w", err)
		}
		dr, err := makeTPUDeviceRemapping(oldIDs, newIDs)
		if err != nil {
			return ctx, fmt.Errorf("failed to remap TPU devices: %w", err)
		}
		ctx = context.WithValue(ctx, vfio.CtxTPUDeviceRemapping, dr)
		if log.IsLogging(log.Debug) {
			log.Debugf("Remapping %d TPU devices:", len(dr.NewBDFByOldBDF))
			for oldBDF, newBDF := range dr.NewBDFByOldBDF {
				log.Debugf("%s => %s", oldBDF, newBDF)
			}
		}
	}
	return ctx, nil
}

func getTPUDeviceRemapIDs(ctx context.Context, k *kernel.Kernel, specs map[string]*specs.Spec, guestByHost map[uint32]uint32) ([]vfio.TPUDeviceRemapID, error) {
	bdfsByHostGroup := make(map[uint32][]string)
	var ids []vfio.TPUDeviceRemapID
	for _, containerName := range slices.Sorted(maps.Keys(specs)) {
		spec := specs[containerName]
		if spec.Linux == nil {
			continue
		}
		containerGroups := make(map[uint32]struct{})
		for _, dev := range spec.Linux.Devices {
			if strings.HasPrefix(dev.Path, "/dev/vfio/") {
				groupStr := strings.TrimPrefix(dev.Path, "/dev/vfio/")
				if groupNum, err := strconv.ParseUint(groupStr, 10, 32); err == nil {
					containerGroups[uint32(groupNum)] = struct{}{}
				}
			}
		}
		for hostGroupNum := range containerGroups {
			bdfs, ok := bdfsByHostGroup[hostGroupNum]
			if !ok {
				var err error
				bdfs, err = getTPUBDFsInGroup(hostGroupNum)
				if err != nil {
					return nil, err
				}
				bdfsByHostGroup[hostGroupNum] = bdfs
			}
			groupNum := hostGroupNum
			if guestNum, ok := guestByHost[hostGroupNum]; ok {
				groupNum = guestNum
			}
			for _, bdf := range bdfs {
				ids = append(ids, vfio.TPUDeviceRemapID{
					ContainerName: containerName,
					BDF:           bdf,
					GroupNum:      groupNum,
				})
			}
		}
	}

	slices.SortFunc(ids, func(a, b vfio.TPUDeviceRemapID) int {
		if c := cmp.Compare(a.ContainerName, b.ContainerName); c != 0 {
			return c
		}
		return cmp.Compare(a.BDF, b.BDF)
	})

	return ids, nil
}

func getTPUBDFsInGroup(groupNum uint32) ([]string, error) {
	return getTPUBDFsInGroupFromSysfs("/sys", groupNum)
}

func getTPUBDFsInGroupFromSysfs(sysfsRoot string, groupNum uint32) ([]string, error) {
	groupDir := fmt.Sprintf("%s/kernel/iommu_groups/%d/devices", sysfsRoot, groupNum)
	entries, err := safeReadDir(groupDir)
	if err != nil {
		return nil, fmt.Errorf("failed to read IOMMU group directory %s: %w", groupDir, err)
	}

	var (
		bdfs        []string
		lastReadErr error
	)
	for _, entry := range entries {
		bdf := entry
		// Read vendor through the IOMMU group device symlink rather than
		// /sys/bus/pci/devices: the sentry chroot bind-mounts only
		// /sys/kernel/iommu_groups/<group> and /sys/devices/pci* (not /sys/bus).
		vendorPath := fmt.Sprintf("%s/%s/vendor", groupDir, bdf)
		vendorBytes, err := safeReadFile(vendorPath)
		if err != nil {
			lastReadErr = err
			continue
		}
		vendor := strings.TrimSpace(string(vendorBytes))
		if vendor == googleVendorID {
			bdfs = append(bdfs, bdf)
		}
	}
	if len(bdfs) == 0 {
		if lastReadErr != nil {
			return nil, fmt.Errorf("no TPU PCI devices (vendor %s) found in IOMMU group %d (%s); last vendor read error: %w", googleVendorID, groupNum, groupDir, lastReadErr)
		}
		return nil, fmt.Errorf("no TPU PCI devices (vendor %s) found in IOMMU group %d (%s)", googleVendorID, groupNum, groupDir)
	}
	return bdfs, nil
}

func safeReadDir(path string) ([]string, error) {
	fd, err := unix.Openat(-1, path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to open directory %s: %w", path, err)
	}
	defer unix.Close(fd)

	var names []string
	buf := make([]byte, 4096)
	for {
		n, err := unix.Getdents(fd, buf)
		if err != nil {
			return nil, fmt.Errorf("failed to get dents for %s: %w", path, err)
		}
		if n == 0 {
			break
		}
		var count int
		_, count, names = unix.ParseDirent(buf[:n], -1, names)
		if count == 0 {
			break
		}
	}
	var filtered []string
	for _, name := range names {
		if name != "." && name != ".." {
			filtered = append(filtered, name)
		}
	}
	return filtered, nil
}

func safeReadFile(path string) ([]byte, error) {
	fd, err := unix.Openat(-1, path, unix.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to open file %s: %w", path, err)
	}
	defer unix.Close(fd)

	var buf [256]byte
	n, err := unix.Read(fd, buf[:])
	if err != nil {
		return nil, fmt.Errorf("failed to read file %s: %w", path, err)
	}
	return buf[:n], nil
}

type tpuDeviceGroupEntry struct {
	bdf      string
	groupNum uint32
}

// groupTPUDeviceRemapIDsByOwners buckets devices by the exact sorted set of
// containers that own each (group, BDF) device. Pairing within identical owner
// sets preserves shared devices across containers even when PCI address order
// changes, while guaranteeing every container opens only host groups in its
// own allocation.
func groupTPUDeviceRemapIDsByOwners(ids []vfio.TPUDeviceRemapID) (map[string][]tpuDeviceGroupEntry, map[string][]string, error) {
	ownersByDevice := make(map[tpuDeviceGroupEntry]map[string]struct{})
	for _, id := range ids {
		if id.ContainerName == "" {
			return nil, nil, fmt.Errorf("TPU device remap entry for group %d (%s) is missing container name", id.GroupNum, id.BDF)
		}
		dev := tpuDeviceGroupEntry{bdf: id.BDF, groupNum: id.GroupNum}
		owners, ok := ownersByDevice[dev]
		if !ok {
			owners = make(map[string]struct{})
			ownersByDevice[dev] = owners
		}
		owners[id.ContainerName] = struct{}{}
	}

	devicesByOwnerKey := make(map[string][]tpuDeviceGroupEntry)
	ownersByKey := make(map[string][]string)
	for dev, ownerSet := range ownersByDevice {
		owners := slices.Sorted(maps.Keys(ownerSet))
		key := strings.Join(owners, "\x00")
		devicesByOwnerKey[key] = append(devicesByOwnerKey[key], dev)
		ownersByKey[key] = owners
	}
	for _, devs := range devicesByOwnerKey {
		slices.SortFunc(devs, func(a, b tpuDeviceGroupEntry) int {
			if c := cmp.Compare(a.bdf, b.bdf); c != 0 {
				return c
			}
			return cmp.Compare(a.groupNum, b.groupNum)
		})
	}
	return devicesByOwnerKey, ownersByKey, nil
}

func makeTPUDeviceRemapping(oldIDs, newIDs []vfio.TPUDeviceRemapID) (*vfio.TPUDeviceRemapping, error) {
	oldByOwners, oldOwnersByKey, err := groupTPUDeviceRemapIDsByOwners(oldIDs)
	if err != nil {
		return nil, fmt.Errorf("invalid saved TPU device remap metadata: %w", err)
	}
	newByOwners, newOwnersByKey, err := groupTPUDeviceRemapIDsByOwners(newIDs)
	if err != nil {
		return nil, fmt.Errorf("invalid restored TPU device remap metadata: %w", err)
	}
	for _, ownerKey := range slices.Sorted(maps.Keys(newByOwners)) {
		if _, ok := oldByOwners[ownerKey]; !ok {
			return nil, fmt.Errorf("containers %v: unexpected %d restored TPU devices with no matching saved TPU devices", newOwnersByKey[ownerKey], len(newByOwners[ownerKey]))
		}
	}

	dr := &vfio.TPUDeviceRemapping{
		NewBDFByOldBDF:     make(map[string]string),
		NewGroupByOldGroup: make(map[uint32]uint32),
		OldGroupByNewGroup: make(map[uint32]uint32),
		NewGroupByNewBDF:   make(map[string]uint32),
	}
	for _, ownerKey := range slices.Sorted(maps.Keys(oldByOwners)) {
		oldList := oldByOwners[ownerKey]
		newList := newByOwners[ownerKey]
		if len(oldList) != len(newList) {
			return nil, fmt.Errorf("containers %v: can't remap %d saved TPU devices to %d restored TPU devices", oldOwnersByKey[ownerKey], len(oldList), len(newList))
		}
		for i := range oldList {
			oldDev := oldList[i]
			newDev := newList[i]

			if existingNewGroup, ok := dr.NewGroupByOldGroup[oldDev.groupNum]; ok {
				if existingNewGroup != newDev.groupNum {
					return nil, fmt.Errorf("old group %d was split into multiple new groups (%d and %d)", oldDev.groupNum, existingNewGroup, newDev.groupNum)
				}
			}
			if existingOldGroup, ok := dr.OldGroupByNewGroup[newDev.groupNum]; ok {
				if existingOldGroup != oldDev.groupNum {
					return nil, fmt.Errorf("multiple old groups (%d and %d) were merged into new group %d", existingOldGroup, oldDev.groupNum, newDev.groupNum)
				}
			}

			dr.NewBDFByOldBDF[oldDev.bdf] = newDev.bdf
			dr.NewGroupByOldGroup[oldDev.groupNum] = newDev.groupNum
			dr.OldGroupByNewGroup[newDev.groupNum] = oldDev.groupNum
			dr.NewGroupByNewBDF[newDev.bdf] = newDev.groupNum
		}
	}
	return dr, nil
}
