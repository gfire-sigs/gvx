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

// Package gpu integrates the optional virtio-gpu extension with rungvx and the
// gvx Sandbox Extension SPI behind the ext_gpu and ext_all build tags.
package gpu

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"

	gpurender "z.gfire.dev/gvx/ext/extensions/gpu/client"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
	"z.gfire.dev/gvx/ext/extensions/gpu/virtgpu"
	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
)

// Mode selects the guest GPU acceleration protocol.
type Mode string

const (
	ModeOff   Mode = "off"
	ModeVenus Mode = "venus"
	ModeVirgl Mode = "virgl"

	defaultMemoryLimit uint64 = 4 << 30
	minMacOSMajor             = 26
)

// ErrRendererUnavailable reports that the external gvx-gpu-renderer worker
// binary cannot be located or started. The runtime never falls back silently
// to software rendering.
var ErrRendererUnavailable = errors.New("gpu: gvx-gpu-renderer worker unavailable")

var errAlreadyAttached = errors.New("gpu: render node already attached to kernel")

// Options configures one GPU Sandbox Extension instance.
type Options struct {
	Mode             Mode
	RendererPath     string
	MemoryLimitBytes uint64
}

// ParseMode validates a GPU mode string ("off", "venus", or "virgl").
// The value "auto" is reserved and rejected with gvx.ErrInvalidConfig so callers
// never receive silent software fallback.
func ParseMode(raw string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(raw))); m {
	case "", ModeOff:
		return ModeOff, nil
	case ModeVenus, ModeVirgl:
		return m, nil
	case "auto":
		return "", fmt.Errorf("%w: -gpu mode %q is reserved and unsupported (want off, venus, or virgl)", gvx.ErrInvalidConfig, raw)
	default:
		return "", fmt.Errorf("%w: unsupported -gpu mode %q (want off, venus, or virgl)", gvx.ErrInvalidConfig, raw)
	}
}

// ParseMemoryLimit parses a GPU memory budget such as "512m", "2g", or raw bytes.
func ParseMemoryLimit(raw string) (uint64, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" || s == "0" {
		return 0, nil
	}
	var mult uint64 = 1
	switch {
	case strings.HasSuffix(s, "gib"):
		mult = 1 << 30
		s = strings.TrimSuffix(s, "gib")
	case strings.HasSuffix(s, "g"):
		mult = 1 << 30
		s = strings.TrimSuffix(s, "g")
	case strings.HasSuffix(s, "mib"):
		mult = 1 << 20
		s = strings.TrimSuffix(s, "mib")
	case strings.HasSuffix(s, "m"):
		mult = 1 << 20
		s = strings.TrimSuffix(s, "m")
	case strings.HasSuffix(s, "kib"):
		mult = 1 << 10
		s = strings.TrimSuffix(s, "kib")
	case strings.HasSuffix(s, "k"):
		mult = 1 << 10
		s = strings.TrimSuffix(s, "k")
	}
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%w: invalid -gpu-memory-limit %q", gvx.ErrInvalidConfig, raw)
	}
	if n > ^uint64(0)/mult {
		return 0, fmt.Errorf("%w: -gpu-memory-limit %q overflows uint64", gvx.ErrInvalidConfig, raw)
	}
	return n * mult, nil
}

func effectiveMemoryLimit(configured, hostRAM uint64) uint64 {
	if configured > 0 {
		return configured
	}
	if hostRAM == 0 {
		return defaultMemoryLimit
	}
	return min(defaultMemoryLimit, hostRAM/4)
}

func parseMacOSMajor(version string) (int, bool) {
	head, _, _ := strings.Cut(strings.TrimSpace(version), ".")
	if head == "" {
		return 0, false
	}
	major, err := strconv.Atoi(head)
	if err != nil || major <= 0 {
		return 0, false
	}
	return major, true
}

func rendererProtoMode(m Mode) (gpuproto.Mode, error) {
	switch m {
	case ModeVenus:
		return gpuproto.ModeVenus, nil
	case ModeVirgl:
		return gpuproto.ModeVirgl, nil
	default:
		return 0, fmt.Errorf("%w: gpu extension requires mode venus or virgl", gvx.ErrInvalidConfig)
	}
}

// Extension implements gvx.Extension for optional virtio-gpu acceleration.
type Extension struct {
	opts Options
	// macOSVersion overrides hostMacOSVersion in unit tests when non-nil.
	macOSVersion func() string
	// hostGOOS overrides runtime.GOOS in the resolved-backend check when
	// non-nil, so tests can simulate another host operating system.
	hostGOOS func() string
}

var _ gvx.HelperSpawnExtension = (*Extension)(nil)

// NewExtension constructs an immutable GPU Extension from opts.
func NewExtension(opts Options) *Extension {
	return &Extension{opts: opts}
}

// resolvedGOOS returns the host operating system for the resolved-backend
// check. Production uses runtime.GOOS. Tests set hostGOOS to simulate a
// Windows host on Linux without changing the extension SPI.
func (e *Extension) resolvedGOOS() string {
	if e.hostGOOS != nil {
		return e.hostGOOS()
	}
	return runtime.GOOS
}

// NeedsHelperSpawn implements gvx.HelperSpawnExtension. OpenPreLockdown locates
// and starts the renderer helper, so core reserves process lockdown ownership
// before calling it and rejects an already locked process with ErrLockdownActive.
func (*Extension) NeedsHelperSpawn() bool {
	return true
}

// Name implements gvx.Extension.Name.
func (*Extension) Name() string {
	return "gpu"
}

// Options returns a copy of the configured extension options.
func (e *Extension) Options() Options {
	return e.opts
}

// Validate implements gvx.Extension.Validate.
func (e *Extension) Validate(env gvx.ValidationEnv) error {
	mode, err := ParseMode(string(e.opts.Mode))
	if err != nil {
		return err
	}
	if mode == ModeOff {
		return fmt.Errorf("%w: gpu extension requires mode venus or virgl", gvx.ErrInvalidConfig)
	}
	if env.IsRestore || env.HasCheckpoint {
		return gvx.ErrCheckpointExtensionUnsupported
	}
	switch {
	case env.GOOS == "darwin" && env.GOARCH == "arm64":
		return e.validateDarwin(mode, env)
	case env.GOOS == "windows" && (env.GOARCH == "amd64" || env.GOARCH == "arm64"):
		return validateWindows(mode, env.Platform)
	case env.GOOS == "linux" && (env.GOARCH == "amd64" || env.GOARCH == "arm64"):
		return validateLinux(mode, env.Platform)
	}
	return fmt.Errorf("%w: GPU mode %s requires darwin/arm64, windows/amd64, windows/arm64, linux/amd64, or linux/arm64, got %s/%s", gvx.ErrPlatformUnavailable, mode, env.GOOS, env.GOARCH)
}

// validateDarwin applies the rules of a darwin/arm64 host. Both modes need the
// hvf backend and macOS 26 or later.
func (e *Extension) validateDarwin(mode Mode, env gvx.ValidationEnv) error {
	versionFn := hostMacOSVersion
	if e.macOSVersion != nil {
		versionFn = e.macOSVersion
	}
	if ver := versionFn(); ver != "" {
		if major, ok := parseMacOSMajor(ver); ok && major < minMacOSMajor {
			return fmt.Errorf("%w: GPU mode %s requires macOS %d or later, got %s", gvx.ErrPlatformUnavailable, mode, minMacOSMajor, ver)
		}
	}
	if env.Platform != "" && env.Platform != gvx.PlatformAuto && env.Platform != gvx.PlatformHVF {
		return fmt.Errorf("%w: GPU mode %s requires the hvf backend, got %q", gvx.ErrPlatformUnavailable, mode, env.Platform)
	}
	return nil
}

// validateWindows applies the rules of a windows/amd64 or windows/arm64 host.
// Only the virgl mode runs there, on the whpx backend. The platform auto is
// valid because OpenPreLockdown refuses it when it resolves to systrap.
func validateWindows(mode Mode, platform gvx.PlatformType) error {
	if err := requireWindowsMode(mode); err != nil {
		return err
	}
	if platform != "" && platform != gvx.PlatformAuto && platform != gvx.PlatformWHPX {
		return fmt.Errorf("%w: GPU mode %s requires the whpx backend, got %q", gvx.ErrPlatformUnavailable, mode, platform)
	}
	return nil
}

// requireWindowsMode refuses each mode that a Windows host cannot run. The venus
// mode needs blob memory and a host Vulkan renderer, which the Windows path lacks.
func requireWindowsMode(mode Mode) error {
	if mode != ModeVirgl {
		return fmt.Errorf("%w: GPU mode %s is not available on windows, use %s", gvx.ErrPlatformUnavailable, mode, ModeVirgl)
	}
	return nil
}

// validateLinux applies the rules of a linux/amd64 or linux/arm64 host. Only
// the virgl mode runs there, on the kvm or systrap backend. The auto platform
// is valid because it resolves to systrap on Linux; OpenPreLockdown rechecks the
// resolved backend.
func validateLinux(mode Mode, platform gvx.PlatformType) error {
	if err := requireLinuxMode(mode); err != nil {
		return err
	}
	switch platform {
	case "", gvx.PlatformAuto, gvx.PlatformKVM, gvx.PlatformSystrap:
		return nil
	default:
		return fmt.Errorf("%w: GPU mode %s requires the kvm or systrap backend on Linux, got %q", gvx.ErrPlatformUnavailable, mode, platform)
	}
}

// requireLinuxMode refuses each mode that a Linux host cannot run yet. The
// first Linux worker is the virglrenderer system executable, so venus is not
// available.
func requireLinuxMode(mode Mode) error {
	if mode != ModeVirgl {
		return fmt.Errorf("%w: GPU mode %s is not available on linux, use %s", gvx.ErrPlatformUnavailable, mode, ModeVirgl)
	}
	return nil
}

// requireBackend refuses a resolved backend that the host or mode cannot run.
// goos is the host operating system and name is the resolved backend. The name
// is hvf on darwin, whpx on Windows, and kvm or systrap on Linux. The systrap
// name is valid on Linux but unsupported on Windows, where it is only the
// fallback when platform auto cannot select whpx. The host check rejects that
// Windows fallback before the renderer worker is located or spawned.
func requireBackend(mode Mode, goos, name string) error {
	switch goos {
	case "darwin":
		if name != string(gvx.PlatformHVF) {
			return fmt.Errorf("%w: GPU mode %s on darwin requires the hvf backend, got resolved backend %q", gvx.ErrPlatformUnavailable, mode, name)
		}
		// hvf runs both venus and virgl.
		return nil
	case "windows":
		if name != string(gvx.PlatformWHPX) {
			return fmt.Errorf("%w: GPU mode %s on windows requires the whpx backend, got resolved backend %q", gvx.ErrPlatformUnavailable, mode, name)
		}
		return requireWindowsMode(mode)
	case "linux":
		switch name {
		case string(gvx.PlatformKVM), string(gvx.PlatformSystrap):
			return requireLinuxMode(mode)
		}
		return fmt.Errorf("%w: GPU mode %s on linux requires the kvm or systrap backend, got resolved backend %q", gvx.ErrPlatformUnavailable, mode, name)
	}
	return fmt.Errorf("%w: GPU mode %s requires a supported host (darwin, windows, linux), got GOOS %q", gvx.ErrPlatformUnavailable, mode, goos)
}

// rejectSystrapSubBlockBlobs fails closed when systrap maps guest memory in
// host blocks larger than a guest page. On a 16 KiB host, or when
// GVX_SYSTRAP_SUBBLOCKS=1 forces the layer on a 4 KiB host, an imported renderer
// buffer takes the composite copy path. The separate renderer worker writes
// the source memfd, and systrap refreshes the private composite page only at a
// guest resume. A guest running continuously in the stub reaches no resume, so
// it reads the stale composite copy; the direct mapping has no copy and stays
// coherent. A zero block size means ordinary 4 KiB systrap and is allowed, and
// the systrap name gate keeps kvm and every other backend out. The check runs
// before the renderer worker is located or spawned.
func rejectSystrapSubBlockBlobs(platformName string, hostBlockSize uint64) error {
	if platformName == string(gvx.PlatformSystrap) && hostBlockSize != 0 {
		return fmt.Errorf("%w: GPU virgl on systrap is unavailable with %d-byte host blocks: the external renderer worker writes imported buffers through private composite pages that systrap refreshes only at guest resume, so a continuously running guest can read stale renderer data; use the kvm backend or a 4 KiB host without GVX_SYSTRAP_SUBBLOCKS=1", gvx.ErrPlatformUnavailable, hostBlockSize)
	}
	return nil
}

// OpenPreLockdown implements gvx.Extension.OpenPreLockdown. It locates and
// launches gvx-gpu-renderer before hostlockdown.Apply runs.
func (e *Extension) OpenPreLockdown(ctx context.Context, env gvx.PreLockdownEnv) (gvx.BoundExtension, error) {
	mode, err := ParseMode(string(e.opts.Mode))
	if err != nil {
		return nil, err
	}
	protoMode, err := rendererProtoMode(mode)
	if err != nil {
		return nil, err
	}
	if err := requireBackend(mode, e.resolvedGOOS(), env.PlatformName); err != nil {
		return nil, err
	}
	if err := rejectSystrapSubBlockBlobs(env.PlatformName, env.HostBlockSize); err != nil {
		return nil, err
	}
	path, err := gpurender.Locate(e.opts.RendererPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRendererUnavailable, err)
	}
	topo, err := virtgpu.SysfsTopology()
	if err != nil {
		return nil, fmt.Errorf("gpu: build sysfs topology: %w", err)
	}
	limit := effectiveMemoryLimit(e.opts.MemoryLimitBytes, env.HostRAMBytes)
	var logLine func(string)
	if env.Logf != nil {
		logLine = func(line string) {
			env.Logf("gvx-gpu-renderer: %s", line)
		}
	}
	client, err := gpurender.Start(ctx, gpurender.Options{
		Path:        path,
		Log:         logLine,
		MemoryLimit: limit,
		Mode:        protoMode,
		SpawnHelper: env.SpawnHelper,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRendererUnavailable, err)
	}
	return &boundGPU{
		mode:        mode,
		memoryLimit: limit,
		topo:        topo,
		client:      client,
	}, nil
}

type boundGPU struct {
	mode        Mode
	memoryLimit uint64
	topo        sys.TopologyAddition

	mu      sync.Mutex
	client  *gpurender.Client
	dev     *virtgpu.Device
	aborted bool
}

var _ gvx.BoundExtension = (*boundGPU)(nil)

func (*boundGPU) NeedsHelperSpawn() bool {
	return true
}

func (b *boundGPU) LockdownRequirements() gvx.ExtensionLockdown {
	return gpuLockdownRequirements(b.client)
}

func (*boundGPU) CheckpointPolicy() gvx.CheckpointPolicy {
	return gvx.CheckpointUnsupported
}

func (b *boundGPU) SysfsTopologies() []sys.TopologyAddition {
	return []sys.TopologyAddition{b.topo}
}

func (b *boundGPU) AttachKernel(_ context.Context, kenv *gvx.KernelEnv) error {
	b.mu.Lock()
	if b.aborted || b.client == nil {
		b.mu.Unlock()
		return gvx.ErrSandboxClosing
	}
	if b.dev != nil {
		b.mu.Unlock()
		return errAlreadyAttached
	}
	client := b.client
	limit := b.memoryLimit
	b.mu.Unlock()

	dev, err := virtgpu.RegisterWithImporter(kenv.VFS, client, kenv.SharedMemory, virtgpu.Limits{BlobBytes: limit})
	if err != nil {
		return fmt.Errorf("gpu: register render node: %w", err)
	}

	b.mu.Lock()
	if b.aborted || b.client == nil {
		b.mu.Unlock()
		dev.ReleaseBlobViews()
		return gvx.ErrSandboxClosing
	}
	b.dev = dev
	b.mu.Unlock()
	return nil
}

func (b *boundGPU) AbortPending() {
	b.mu.Lock()
	b.aborted = true
	client := b.client
	b.client = nil
	b.mu.Unlock()
	if client != nil {
		_ = client.Close()
	}
}

func (b *boundGPU) Close(guestUnmapped bool) error {
	b.mu.Lock()
	b.aborted = true
	client := b.client
	b.client = nil
	var dev *virtgpu.Device
	if guestUnmapped {
		dev = b.dev
		b.dev = nil
	}
	b.mu.Unlock()

	var err error
	if client != nil {
		err = client.Close()
	}
	if dev != nil {
		dev.ReleaseBlobViews()
	}
	return err
}

func (b *boundGPU) snapshot() map[string]any {
	b.mu.Lock()
	client := b.client
	dev := b.dev
	aborted := b.aborted
	b.mu.Unlock()

	out := map[string]any{
		"mode":               string(b.mode),
		"memory_limit_bytes": b.memoryLimit,
		"aborted":            aborted,
	}
	if dev != nil {
		out["blob_bytes"] = dev.BlobBytes()
	}
	if client != nil {
		out["renderer_pid"] = client.PID()
		out["renderer_build"] = client.Build()
	}
	return out
}

func (b *boundGPU) Inspect() (json.RawMessage, error) {
	return json.Marshal(b.snapshot())
}

func (b *boundGPU) Stats() (json.RawMessage, error) {
	return json.Marshal(b.snapshot())
}

// CLIPlugin integrates GPU flags and build metadata into rungvx.
type CLIPlugin struct {
	modeRaw     string
	renderer    string
	memLimitRaw string
}

// NewCLIPlugin returns a fresh CLIPlugin instance for rungvx.MainWithPlugins.
func NewCLIPlugin() *CLIPlugin {
	return &CLIPlugin{}
}

// Name implements rungvx.CLIPlugin.Name.
func (*CLIPlugin) Name() string {
	return "gpu"
}

// BuildSummary implements rungvx.CLIPlugin.BuildSummary.
func (*CLIPlugin) BuildSummary() string {
	return "modes=venus,virgl"
}

// RegisterFlags implements rungvx.CLIPlugin.RegisterFlags.
func (p *CLIPlugin) RegisterFlags(fs *flag.FlagSet) {
	p.modeRaw = ""
	p.renderer = ""
	p.memLimitRaw = ""
	fs.StringVar(&p.modeRaw, "gpu", "", "Enable virtio-gpu acceleration (off, venus, virgl)")
	fs.StringVar(&p.renderer, "gpu-renderer", "", "Path to the external gvx-gpu-renderer worker binary")
	fs.StringVar(&p.memLimitRaw, "gpu-memory-limit", "", "Maximum imported GPU shared memory per sandbox (for example 512m, 2g)")
}

// ApplyConfig implements rungvx.CLIPlugin.ApplyConfig.
func (p *CLIPlugin) ApplyConfig(cfg *gvx.Config) error {
	mode, err := ParseMode(p.modeRaw)
	if err != nil {
		return err
	}
	limitBytes, err := ParseMemoryLimit(p.memLimitRaw)
	if err != nil {
		return err
	}
	if mode == ModeOff {
		if strings.TrimSpace(p.renderer) != "" || limitBytes > 0 {
			return fmt.Errorf("%w: -gpu-renderer and -gpu-memory-limit require -gpu", gvx.ErrInvalidConfig)
		}
		return nil
	}
	cfg.Extensions = append(cfg.Extensions, NewExtension(Options{
		Mode:             mode,
		RendererPath:     strings.TrimSpace(p.renderer),
		MemoryLimitBytes: limitBytes,
	}))
	return nil
}
