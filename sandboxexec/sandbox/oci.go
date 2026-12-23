//go:build linux

// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sandbox

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

// defaultInitArgs is the placeholder init that keeps the sandbox alive for
// Exec calls.
var defaultInitArgs = []string{"/bin/sleep", "infinity"}

// baseEnv is prepended to the process environment unless SkipBaseEnv is set.
var baseEnv = []string{"PATH=/bin:/usr/bin:/usr/local/bin"}

var hostBinaryDirs = []string{"/bin", "/usr", "/lib", "/lib64", "/etc/alternatives"}

const defaultRootfsDir = "rootfs"

// bundleConfig holds configuration for creating an OCI bundle. The zero value
// of every field reproduces the default sandbox layout.
type bundleConfig struct {
	ID          string
	RuntimeDir  string
	Network     NetworkMode
	Mounts      []Mount
	Env         []string
	Annotations map[string]string
	WorkingDir  string
	Hostname    string

	// RootPath is the container's root filesystem.
	RootPath string

	// RootReadonly mounts the container's root filesystem read-only.
	RootReadonly bool

	// User is the user the init process runs as. Defaults to 0:0.
	User *specs.User

	// Capabilities is the capability set of the init process. When nil, the
	// runtime applies its own default.
	Capabilities *specs.LinuxCapabilities

	// Namespaces are appended to the namespace set.
	Namespaces []specs.LinuxNamespace

	// UIDMappings and GIDMappings replace the default ID mappings when either
	// is non-nil.
	UIDMappings []specs.LinuxIDMapping
	GIDMappings []specs.LinuxIDMapping

	// HostRootIDMapping maps container ID 0 to host ID 0 when the sandbox is
	// created as root with a new user namespace and container ID 0 is not
	// mapped otherwise.
	HostRootIDMapping bool

	// SkipDefaultNamespaces omits the automatic namespaces and the ID
	// mappings that come with them.
	SkipDefaultNamespaces bool

	// SkipLinuxSystemMounts omits the automatic /proc and /dev mounts.
	SkipLinuxSystemMounts bool

	// SkipHostBinaryMounts omits the read-only binds of the host's binary and
	// library directories.
	SkipHostBinaryMounts bool

	// SkipBaseEnv omits the default PATH entry otherwise prepended to Env.
	SkipBaseEnv bool
}

// ociType returns the OCI filesystem type name for t.
func (t MountType) ociType() (string, error) {
	switch t {
	case MountTypeBind:
		return "bind", nil
	case MountTypeTmpfs:
		return "tmpfs", nil
	case MountTypeProc:
		return "proc", nil
	case MountTypeSysfs:
		return "sysfs", nil
	case MountTypeDevtmpfs:
		return "devtmpfs", nil
	case MountTypeDevpts:
		return "devpts", nil
	case MountTypeCgroup:
		return "cgroupfs", nil
	}
	return "", fmt.Errorf("unknown mount type %d", t)
}

// ociMount converts m into an OCI mount entry.
func (m Mount) ociMount() (specs.Mount, error) {
	fsType, err := m.Type.ociType()
	if err != nil {
		return specs.Mount{}, err
	}
	source := m.Source
	if source != "" {
		source = filepath.Clean(source)
	}
	var opts []string
	for _, o := range []struct {
		set  bool
		name string
	}{
		{m.Recursive, "rbind"},
		{m.Private, "rprivate"},
		{m.NoSuid, "nosuid"},
		{m.NoDev, "nodev"},
		{m.ReadOnly, "ro"},
	} {
		if o.set {
			opts = append(opts, o.name)
		}
	}
	if m.Mode != nil {
		opts = append(opts, fmt.Sprintf("mode=%04o", *m.Mode))
	}

	return specs.Mount{
		Destination: filepath.Clean(m.Destination),
		Source:      source,
		Type:        fsType,
		Options:     opts,
	}, nil
}

// namespaces returns the namespace set of the spec described by cfg.
func (cfg *bundleConfig) namespaces() []specs.LinuxNamespace {
	var namespaces []specs.LinuxNamespace
	if !cfg.SkipDefaultNamespaces {
		namespaces = []specs.LinuxNamespace{
			{Type: specs.PIDNamespace},
			{Type: specs.MountNamespace},
			{Type: specs.UTSNamespace},
			{Type: specs.IPCNamespace},
		}
		if os.Geteuid() != 0 {
			namespaces = append(namespaces, specs.LinuxNamespace{Type: specs.UserNamespace})
		}
		if cfg.Network == NetworkModeSandbox {
			namespaces = append(namespaces, specs.LinuxNamespace{Type: specs.NetworkNamespace})
		}
	}
	return append(namespaces, cfg.Namespaces...)
}

// hasNewUserNamespace reports whether the sandbox gets a new user namespace.
// Like runsc, it looks only at the first user namespace in the set.
func hasNewUserNamespace(namespaces []specs.LinuxNamespace) bool {
	for _, ns := range namespaces {
		if ns.Type == specs.UserNamespace {
			return ns.Path == ""
		}
	}
	return false
}

// idMappings returns the UID and GID mappings of the spec described by cfg,
// given its namespace set.
//
// A sandbox created as root with a new user namespace must map container
// UID 0 and GID 0. If the mappings leave either unmapped, idMappings maps it
// to host ID 0 when cfg.HostRootIDMapping is set, and fails otherwise.
func (cfg *bundleConfig) idMappings(namespaces []specs.LinuxNamespace) (uidMappings, gidMappings []specs.LinuxIDMapping, err error) {
	newUserNS := hasNewUserNamespace(namespaces)
	if !newUserNS {
		if cfg.UIDMappings != nil || cfg.GIDMappings != nil {
			return nil, nil, fmt.Errorf("UID and GID mappings require a new user namespace")
		}
		if cfg.HostRootIDMapping {
			return nil, nil, fmt.Errorf("host root ID mapping requires a new user namespace")
		}
	}

	switch {
	case cfg.UIDMappings != nil || cfg.GIDMappings != nil:
		uidMappings = slices.Clone(cfg.UIDMappings)
		gidMappings = slices.Clone(cfg.GIDMappings)
	case os.Geteuid() != 0 && !cfg.SkipDefaultNamespaces:
		uidMappings = []specs.LinuxIDMapping{
			{ContainerID: 0, HostID: uint32(os.Geteuid()), Size: 1},
		}
		gidMappings = []specs.LinuxIDMapping{
			{ContainerID: 0, HostID: uint32(os.Getegid()), Size: 1},
		}
	}
	if err := checkIDMappings("UID", uidMappings); err != nil {
		return nil, nil, err
	}
	if err := checkIDMappings("GID", gidMappings); err != nil {
		return nil, nil, err
	}

	if os.Geteuid() == 0 && newUserNS {
		if uidMappings, err = cfg.mapRootID("UID", uidMappings); err != nil {
			return nil, nil, err
		}
		if gidMappings, err = cfg.mapRootID("GID", gidMappings); err != nil {
			return nil, nil, err
		}
	}
	return uidMappings, gidMappings, nil
}

// checkIDMappings fails if a mapping has size 0 or extends past the largest
// valid ID.
func checkIDMappings(kind string, mappings []specs.LinuxIDMapping) error {
	for _, m := range mappings {
		if m.Size == 0 {
			return fmt.Errorf("invalid %s mapping %+v: size must be positive", kind, m)
		}
		if uint64(m.ContainerID)+uint64(m.Size) > math.MaxUint32 ||
			uint64(m.HostID)+uint64(m.Size) > math.MaxUint32 {
			return fmt.Errorf("invalid %s mapping %+v: range extends past %s %d", kind, m, kind, uint32(math.MaxUint32-1))
		}
	}
	return nil
}

// mapRootID returns mappings with container ID 0 mapped, as a sandbox created
// as root with a new user namespace requires.
func (cfg *bundleConfig) mapRootID(kind string, mappings []specs.LinuxIDMapping) ([]specs.LinuxIDMapping, error) {
	hostZeroMapped := false
	for _, m := range mappings {
		if m.ContainerID == 0 {
			return mappings, nil
		}
		if m.HostID == 0 {
			hostZeroMapped = true
		}
	}
	if !cfg.HostRootIDMapping {
		return nil, fmt.Errorf("a sandbox created as root with a new user namespace must map container %s 0; map it with WithIDMappings, or map it to host %s 0 with WithHostRootIDMapping", kind, kind)
	}
	if hostZeroMapped {
		return nil, fmt.Errorf("cannot map container %s 0 to host %s 0: host %s 0 is already mapped to another container %s", kind, kind, kind, kind)
	}
	return append(mappings, specs.LinuxIDMapping{ContainerID: 0, HostID: 0, Size: 1}), nil
}

// newSpec builds the OCI runtime specification described by cfg.
func newSpec(cfg bundleConfig) (*specs.Spec, error) {
	// Without an explicit root, the container gets an empty root filesystem.
	rootPath := cfg.RootPath
	if rootPath == "" {
		rootPath = defaultRootfsDir
	}

	namespaces := cfg.namespaces()
	uidMappings, gidMappings, err := cfg.idMappings(namespaces)
	if err != nil {
		return nil, err
	}

	user := specs.User{UID: 0, GID: 0}
	if cfg.User != nil {
		user = *cfg.User
	}

	spec := &specs.Spec{
		Version:     "1.0.0",
		Annotations: cfg.Annotations,
		Root: &specs.Root{
			Path:     rootPath,
			Readonly: cfg.RootReadonly,
		},
		Process: &specs.Process{
			User:         user,
			Args:         defaultInitArgs,
			Cwd:          cfg.WorkingDir,
			Capabilities: cfg.Capabilities,
		},
		// enable basic namespaces for gVisor.
		Linux: &specs.Linux{
			Namespaces:  namespaces,
			UIDMappings: uidMappings,
			GIDMappings: gidMappings,
		},
		Hostname: cfg.Hostname,
	}

	if cfg.SkipBaseEnv {
		spec.Process.Env = cfg.Env
	} else {
		spec.Process.Env = slices.Concat(baseEnv, cfg.Env)
	}

	if !cfg.SkipLinuxSystemMounts {
		spec.Mounts = append(spec.Mounts,
			specs.Mount{Destination: "/proc", Type: "proc", Source: "proc"},
			specs.Mount{Destination: "/dev", Type: "tmpfs", Source: "tmpfs"},
		)
	}

	// Map host binaries & libraries as readonly. The binaries will be
	// executed in gVisor sandbox, not on the host.
	if !cfg.SkipHostBinaryMounts {
		for _, p := range hostBinaryDirs {
			if _, err := os.Stat(p); err == nil {
				opts := []string{"rbind", "ro", "nosuid", "nodev"}
				if p == "/etc/alternatives" {
					opts = []string{"rbind", "ro"}
				}
				spec.Mounts = append(spec.Mounts, specs.Mount{
					Destination: p,
					Type:        "bind",
					Source:      p,
					Options:     opts,
				})
			}
		}
	}

	// Add custom mounts. Custom mounts overriding default host mounts create duplicate OCI
	// entries. The later entry overrides the earlier one, as expected by OCI specs.
	for _, m := range cfg.Mounts {
		om, err := m.ociMount()
		if err != nil {
			return nil, err
		}
		spec.Mounts = append(spec.Mounts, om)
	}

	return spec, nil
}

// newBundle creates an OCI bundle on the fly with the given configuration and
// returns its directory.
func newBundle(cfg bundleConfig) (string, error) {
	spec, err := newSpec(cfg)
	if err != nil {
		return "", err
	}

	bundleDir := filepath.Join(cfg.RuntimeDir, cfg.ID)
	if err := os.MkdirAll(bundleDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create bundle directories: %w", err)
	}

	// Write the spec to config.json. It can hold secrets, such as environment
	// variables, so only the owner may read it. O_EXCL creates a new file, so
	// no descriptor opened earlier can read it. O_EXCL also does not follow a
	// symlink at config.json. Create config.json first, so that New changes
	// nothing in a bundle directory that already holds one.
	configPath := filepath.Join(bundleDir, "config.json")
	configFile, err := os.OpenFile(configPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", fmt.Errorf("failed to create config.json: %w", err)
	}
	encoder := json.NewEncoder(configFile)
	encoder.SetIndent("", "  ")
	err = encoder.Encode(spec)
	if closeErr := configFile.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		// Remove the file, so that a retry with the same ID can create it.
		os.Remove(configPath)
		return "", fmt.Errorf("failed to write config.json: %w", err)
	}
	if cfg.RootPath == "" {
		if err := os.MkdirAll(filepath.Join(bundleDir, defaultRootfsDir), 0755); err != nil {
			os.Remove(configPath)
			return "", fmt.Errorf("failed to create bundle directories: %w", err)
		}
	}

	return bundleDir, nil
}
