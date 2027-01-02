package main

import (
	"errors"
	"go/token"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func importLines(imports ...string) string {
	var b strings.Builder
	b.WriteString("package p\n\nimport (\n")
	for _, imp := range imports {
		b.WriteString("\t_ \"" + imp + "\"\n")
	}
	b.WriteString(")\n")
	return b.String()
}

// boundaryCheck writes one file and returns the violations that auditFileImports reports.
func boundaryCheck(t *testing.T, rel, body string) []BoundaryViolation {
	t.Helper()
	root := t.TempDir()
	writeTestFile(t, root, rel, body)
	vs, err := auditFileImports(token.NewFileSet(), filepath.Join(root, filepath.FromSlash(rel)), rel, ClassifyFile(rel))
	if err != nil {
		t.Fatalf("auditFileImports(%s): %v", rel, err)
	}
	return vs
}

func TestBoundaryAllowListsFollowSpecTable(t *testing.T) {
	t.Parallel()

	m := modulePrefix
	cases := []struct {
		name    string
		file    string
		imports []string
		bad     []string
	}{
		{
			name: "isolated shim interop imports upstream without the root module", file: "tools/shiminterop/shim_manager_linux_test.go",
			imports: []string{"github.com/containerd/containerd/v2/core/runtime/v2", "github.com/containerd/containerd/api/runtime/task/v3", "github.com/containerd/typeurl/v2", "golang.org/x/sys/unix"},
			bad:     []string{m + "internal/gvxshim", m + "pkg/gvx", m + "pkg/sentry/kernel", m + "runsc/boot", m + "cmd/containerd-shim-gvx-v2"},
		},
		{
			name: "isolated viewer module imports graphics and own subpackages without root runtime", file: "cmd/gvx-viewer/app.go",
			imports: []string{"github.com/ebitengine/oto/v3", "github.com/ironpark/ggfx", "github.com/ironpark/ggui/wdfx", "github.com/ironpark/ggwd", "github.com/ironpark/ggwd/native", "github.com/ironpark/ggwd/renderer", "golang.org/x/sys/windows", "golang.org/x/sys/windows/registry", m + "cmd/gvx-viewer/ctrl", m + "cmd/gvx-viewer/rfb", m + "cmd/gvx-viewer/screen"},
			bad:     []string{m + "pkg/gvx", m + "pkg/gvx/control", m + "pkg/sentry/kernel", m + "internal/gvxshim", m + "cmd/rungvx", m + "ext/extensions/gpu", m + "runsc/boot"},
		},
		{
			name: "shim command only composes the adapter", file: "cmd/containerd-shim-gvx-v2/main.go",
			imports: []string{m + "internal/gvxshim", "os"},
			bad:     []string{m + "pkg/gvx", m + "pkg/sentry/kernel", m + "runsc/boot", m + "shim/v1/cli"},
		},
		{
			name: "shim control has no guest runtime dependency", file: "internal/gvxshim/service.go",
			imports: []string{"context", "golang.org/x/sys/unix", "golang.org/x/sys/windows", "github.com/Microsoft/go-winio", "github.com/containerd/ttrpc", "github.com/containerd/containerd/api/runtime/task/v3", "github.com/containerd/containerd/v2/pkg/identifiers", "google.golang.org/grpc/status", "google.golang.org/protobuf/proto"},
			bad:     []string{m + "pkg/gvx", m + "pkg/hostlockdown", m + "pkg/sentry/kernel", m + "runsc/boot", m + "cmd/rungvx", m + "shim/v1/cli", "github.com/containerd/containerd/v2/pkg/shim", "github.com/containerd/containerd/v2/client"},
		},
		{
			name: "cmd/rungvx only composes pkg/rungvx", file: "cmd/rungvx/main.go",
			imports: []string{m + "pkg/rungvx", "os"},
			bad:     []string{m + "pkg/gvx", m + "pkg/oci", m + "pkg/netbackend", m + "pkg/hostlockdown", m + "pkg/sentry/kernel"},
		},
		{
			name: "pkg/rungvx may import gvx and oci only", file: "pkg/rungvx/main.go",
			imports: []string{m + "pkg/gvx", m + "pkg/oci", "flag"},
			bad:     []string{m + "pkg/netbackend", m + "pkg/hostlockdown", m + "pkg/sentry/kernel", m + "pkg/log", m + "pkg/gvx/exttest"},
		},
		{
			name: "ext module composes extensions without kernel or internal imports", file: "ext/extensions/gpu/plugin.go",
			imports: []string{m + "pkg/gvx", m + "pkg/gvx/shm", m + "pkg/fd", m + "pkg/sentry/fsimpl/sys", "golang.org/x/sys/unix"},
			bad:     []string{m + "pkg/sentry/kernel", m + "pkg/sentry/platform/hvf", m + "pkg/hostlockdown", m + "pkg/gvx/exttest", m + "internal/xsys/unix", m + "ext/extensions/gpu/client/gpurendertest"},
		},
		{
			name: "ext virtgpu driver isolates renderer client and platform backends", file: "ext/extensions/gpu/virtgpu/blob.go",
			imports: []string{m + "ext/extensions/gpu/gpuproto", m + "pkg/gvx/shm", m + "pkg/sentry/vfs", m + "pkg/sentry/memmap", m + "pkg/sentry/kernel", m + "pkg/fd"},
			bad:     []string{m + "pkg/gvx", m + "pkg/gvx/control", m + "pkg/gvx/exttest", m + "pkg/sentry/platform/hvf", m + "pkg/sentry/mm", m + "ext/extensions/gpu/client", m + "ext/extensions/gpu/client/gpurendertest", m + "internal/xsys/unix", "golang.org/x/sys/unix"},
		},
		{
			name: "pkg/gvx coordinates the subsystems", file: "pkg/gvx/sandbox.go",
			imports: []string{m + "pkg/oci", m + "pkg/netbackend", m + "pkg/hostlockdown", m + "pkg/sentry/vfs", m + "pkg/sentry/kernel", m + "pkg/fd", m + "pkg/tcpip/stack", m + "pkg/context", m + "pkg/cpuid"},
			bad:     []string{m + "cmd/rungvx", m + "pkg/rungvx", m + "pkg/gvx/exttest", m + "pkg/rand", m + "pkg/unet", m + "internal/gvxshim"},
		},
		{
			name: "pkg/oci stays independent of the sentry", file: "pkg/oci/pull.go",
			imports: []string{m + "pkg/abi/linux", m + "pkg/erofs", "github.com/distribution/reference", "github.com/opencontainers/go-digest", "github.com/opencontainers/image-spec/specs-go/v1", "github.com/klauspost/compress/zstd", "github.com/cespare/xxhash/v2", "archive/tar"},
			bad:     []string{m + "pkg/sentry/kernel", m + "pkg/sentry/vfs", m + "pkg/hostlockdown", m + "pkg/tcpip", m + "pkg/log", "github.com/containerd/containerd/v2/client", "google.golang.org/grpc", "go.opentelemetry.io/otel", "k8s.io/apimachinery/pkg/apis/meta/v1"},
		},
		{
			name: "pkg/netbackend bridges tcpip", file: "pkg/netbackend/nat.go",
			imports: []string{m + "pkg/tcpip", m + "pkg/tcpip/stack", m + "pkg/tcpip/adapters/gonet", m + "pkg/buffer", m + "pkg/waiter", "golang.zx2c4.com/wireguard/device", "golang.org/x/sys/windows"},
			bad:     []string{m + "pkg/sentry/kernel", m + "pkg/sentry/vfs", m + "pkg/hostlockdown", m + "pkg/log"},
		},
		{
			name: "pkg/hostlockdown touches host APIs only", file: "pkg/hostlockdown/lockdown_darwin.go",
			imports: []string{"golang.org/x/sys/unix", "golang.org/x/sys/windows"},
			bad:     []string{m + "pkg/sentry/kernel", m + "pkg/tcpip", m + "pkg/log", m + "pkg/fd"},
		},
		{
			name: "whpx backend", file: "pkg/sentry/platform/whpx/whpx.go",
			imports: []string{m + "pkg/sentry/platform", m + "pkg/memutil", m + "pkg/abi/linux", "golang.org/x/sys/windows", m + "pkg/context", m + "pkg/hostarch", m + "pkg/sentry/arch", m + "pkg/sentry/memmap"},
			bad:     []string{m + "pkg/sentry/kernel", m + "pkg/sentry/vfs", m + "pkg/sentry/platform/hvf", m + "pkg/sentry/platform/systrap", "golang.org/x/sys/unix", m + "pkg/hostlockdown"},
		},
		{
			name: "hvf backend", file: "pkg/sentry/platform/hvf/hvf.go",
			imports: []string{m + "pkg/sentry/platform", m + "pkg/memutil", m + "pkg/abi/linux", "golang.org/x/sys/unix", m + "pkg/usermem"},
			bad:     []string{m + "pkg/sentry/kernel", m + "pkg/sentry/vfs", m + "pkg/sentry/platform/whpx", m + "pkg/hostlockdown", "golang.org/x/sys/windows"},
		},
		{
			name: "systrap sibling file", file: "pkg/sentry/platform/systrap/systrap_xplat.go",
			imports: []string{m + "pkg/sentry/platform", m + "pkg/memutil", m + "pkg/abi/linux", "golang.org/x/arch/x86/x86asm", "golang.org/x/arch/arm64/arm64asm", "golang.org/x/sys/windows"},
			bad:     []string{m + "pkg/sentry/kernel", m + "pkg/sentry/platform/whpx", m + "pkg/sentry/platform/hvf", m + "pkg/rand"},
		},
		{
			name: "hostfs mounts host files", file: "pkg/sentry/fsimpl/hostfs/hostfs.go",
			imports: []string{m + "pkg/sentry/vfs", m + "pkg/abi/linux", m + "pkg/fd", "golang.org/x/sys/windows", "golang.org/x/sys/unix", m + "pkg/sentry/kernel/auth", m + "pkg/sentry/limits", m + "pkg/sentry/socket/unix/transport"},
			bad:     []string{m + "pkg/sentry/platform", m + "pkg/sentry/platform/hvf", m + "pkg/rand"},
		},
		{
			name: "pkg/sync sibling file", file: "pkg/sync/futex_windows.go",
			imports: []string{"golang.org/x/sys/windows/registry", "sync/atomic"},
			bad:     []string{m + "pkg/sentry/kernel", m + "pkg/gohacks"},
		},
		{
			name: "pkg/memutil sibling file", file: "pkg/memutil/memutil_darwin.go",
			imports: []string{"golang.org/x/sys/unix"},
			bad:     []string{m + "pkg/sentry/usage", m + "pkg/hostarch"},
		},
		{
			name: "pkg/fd sibling file", file: "pkg/fd/fd_windows.go",
			imports: []string{"golang.org/x/sys/windows", "golang.org/x/sys/unix"},
			bad:     []string{m + "pkg/sentry/vfs", m + "pkg/log"},
		},
		{
			name: "binder core imports protocol packages only", file: "pkg/sentry/devices/binder/bcore/transact.go",
			imports: []string{"container/heap", "encoding/binary", "sort", m + "pkg/abi/linux", m + "pkg/errors/linuxerr", m + "pkg/sync"},
			bad:     []string{m + "pkg/sentry/kernel", m + "pkg/sentry/vfs", m + "pkg/sentry/memmap", m + "pkg/usermem", m + "pkg/gvx"},
		},
		{
			name: "binder glue calls the core and the sentry", file: "pkg/sentry/devices/binder/device.go",
			imports: []string{m + "pkg/sentry/devices/binder/bcore", m + "pkg/sentry/kernel", m + "pkg/sentry/vfs", m + "pkg/usermem", m + "pkg/sentry/memmap"},
			bad:     []string{m + "pkg/sentry/platform/systrap", m + "pkg/gvx", m + "pkg/hostlockdown"},
		},
		{
			name: "binderfs mounts the binder device", file: "pkg/sentry/fsimpl/binderfs/binderfs.go",
			imports: []string{m + "pkg/sentry/devices/binder", m + "pkg/sentry/fsimpl/kernfs", m + "pkg/sentry/vfs", m + "pkg/refs"},
			bad:     []string{m + "pkg/sentry/platform/systrap", m + "pkg/gvx", m + "pkg/sentry/devices/binder/bcore"},
		},
		{
			name: "loop devices use the VFS and the block registry", file: "pkg/sentry/devices/loopdev/block.go",
			imports: []string{m + "pkg/sentry/blockdev", m + "pkg/sentry/vfs", m + "pkg/sentry/memmap", m + "pkg/sentry/kernel", m + "pkg/usermem", m + "pkg/sync", m + "pkg/errors/linuxerr"},
			bad:     []string{m + "pkg/sentry/platform/systrap", m + "pkg/gvx"},
		},
		{
			name: "ext4 image parser uses the standard library only", file: "pkg/sentry/fsimpl/ext4ro/image/image.go",
			imports: []string{"encoding/binary", "errors", "io"},
			bad:     []string{m + "pkg/sentry/vfs", m + "pkg/gvx"},
		},
		{
			name: "ext4ro file system uses the image parser, kernfs, and tmpfs", file: "pkg/sentry/fsimpl/ext4ro/filesystem.go",
			imports: []string{m + "pkg/sentry/fsimpl/ext4ro/image", m + "pkg/sentry/devices/loopdev", m + "pkg/sentry/fsimpl/kernfs", m + "pkg/sentry/fsimpl/tmpfs", m + "pkg/sentry/vfs", m + "pkg/abi/linux"},
			bad:     []string{m + "pkg/sentry/platform/systrap", m + "pkg/gvx"},
		},
		{
			name: "bpf map types use linuxerr only", file: "pkg/sentry/bpfmap/map.go",
			imports: []string{"encoding/binary", m + "pkg/errors/linuxerr"},
			bad:     []string{m + "pkg/sentry/kernel", m + "pkg/sentry/vfs"},
		},
		{
			name: "evdev core uses linuxerr and sync only", file: "pkg/sentry/devices/input/evdev/client.go",
			imports: []string{"encoding/binary", "slices", m + "pkg/errors/linuxerr", m + "pkg/sync"},
			bad:     []string{m + "pkg/sentry/kernel", m + "pkg/sentry/vfs", m + "pkg/sentry/memmap", m + "pkg/usermem", m + "pkg/gvx"},
		},
		{
			name: "input event files use the VFS, the kernel, and the evdev core", file: "pkg/sentry/devices/input/eventfile.go",
			imports: []string{"slices", m + "pkg/sentry/devices/input/evdev", m + "pkg/sentry/vfs", m + "pkg/sentry/kernel", m + "pkg/sentry/kernel/auth", m + "pkg/sentry/arch", m + "pkg/sentry/ktime", m + "pkg/waiter", m + "pkg/sync", m + "pkg/errors/linuxerr", m + "pkg/hostarch", m + "pkg/context", m + "pkg/usermem", m + "pkg/abi/linux"},
			bad:     []string{m + "pkg/sentry/platform/systrap", m + "pkg/gvx", m + "pkg/sentry/pgalloc", m + "pkg/sentry/fsimpl/tmpfs", m + "pkg/sentry/usage"},
		},
		{
			name: "dma heap device uses the VFS and tmpfs", file: "pkg/sentry/devices/dmaheap/dmaheap.go",
			imports: []string{m + "pkg/sentry/fsimpl/tmpfs", m + "pkg/sentry/vfs", m + "pkg/sentry/kernel", m + "pkg/sentry/kernel/auth", m + "pkg/sentry/usage", m + "pkg/sentry/arch", m + "pkg/abi/linux", m + "pkg/errors/linuxerr", m + "pkg/hostarch", m + "pkg/context", m + "pkg/usermem"},
			bad:     []string{m + "pkg/sentry/platform/systrap", m + "pkg/gvx", m + "pkg/sentry/pgalloc"},
		},
		{
			name: "dma heap buffer maps guest pages through tmpfs", file: "pkg/sentry/devices/dmaheap/buffer.go",
			imports: []string{"encoding/binary", m + "pkg/sentry/memmap", m + "pkg/sync", m + "pkg/sentry/vfs", m + "pkg/sentry/kernel", m + "pkg/errors/linuxerr", m + "pkg/hostarch", m + "pkg/sentry/arch", m + "pkg/usermem", m + "pkg/context", m + "pkg/abi/linux"},
			bad:     []string{m + "pkg/sentry/platform/hvf", m + "pkg/hostlockdown"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if vs := boundaryCheck(t, tc.file, importLines(tc.imports...)); len(vs) != 0 {
				t.Errorf("allowed imports flagged: %v", vs)
			}
			for _, bad := range tc.bad {
				vs := boundaryCheck(t, tc.file, importLines(bad))
				if len(vs) != 1 {
					t.Errorf("import %s: got %d violations, want 1", bad, len(vs))
					continue
				}
				if !errors.Is(vs[0], errForbiddenImport) {
					t.Errorf("violation does not wrap errForbiddenImport: %v", vs[0])
				}
			}
		})
	}
}

func TestBoundaryForbiddenListCoversUpstreamTierThreeFiles(t *testing.T) {
	t.Parallel()

	m := modulePrefix
	// Kernel is upstream code: only the forbidden column applies.
	if vs := boundaryCheck(t, "pkg/sentry/kernel/task.go", importLines(m+"pkg/tcpip", m+"pkg/sentry/mm", "golang.org/x/sys/unix")); len(vs) != 0 {
		t.Errorf("kernel imports of unlisted packages flagged: %v", vs)
	}
	if vs := boundaryCheck(t, "pkg/sentry/kernel/task.go", importLines("golang.org/x/sys/windows")); len(vs) != 1 {
		t.Errorf("kernel import of x/sys/windows: %d violations, want 1", len(vs))
	}
	if vs := boundaryCheck(t, "pkg/sentry/kernel/task.go", importLines(m+"pkg/hostlockdown")); len(vs) != 1 {
		t.Errorf("kernel import of hostlockdown: %d violations, want 1", len(vs))
	}
	// pkg/sync is upstream code in Tier 3 but its sibling files are Tier 2.
	if vs := boundaryCheck(t, "pkg/sync/mutex.go", importLines(m+"pkg/gohacks", m+"pkg/goid")); len(vs) != 0 {
		t.Errorf("upstream pkg/sync imports flagged: %v", vs)
	}
	if vs := boundaryCheck(t, "pkg/sync/mutex.go", importLines(m+"pkg/sentry/usage")); len(vs) != 1 {
		t.Errorf("upstream pkg/sync import of sentry: %d violations, want 1", len(vs))
	}
}

func TestBoundaryIgnoresUpstreamFilesNoWindowsOrMacTargetBuilds(t *testing.T) {
	t.Parallel()

	m := modulePrefix
	// systrap upstream code imports the kernel on Linux; the fence keeps it out of Windows and macOS builds.
	linuxOnly := "//go:build linux\n\n" + importLines(m+"pkg/sentry/kernel")
	if vs := boundaryCheck(t, "pkg/sentry/platform/systrap/subprocess_amd64.go", linuxOnly); len(vs) != 0 {
		t.Errorf("linux-only upstream file flagged: %v", vs)
	}
	if vs := boundaryCheck(t, "pkg/sentry/platform/systrap/subprocess_linux.go", importLines(m+"pkg/sentry/kernel")); len(vs) != 0 {
		t.Errorf("_linux upstream file flagged: %v", vs)
	}
	if vs := boundaryCheck(t, "pkg/sentry/platform/systrap/subprocess.go", importLines(m+"pkg/sentry/kernel")); len(vs) != 1 {
		t.Errorf("unconstrained upstream file: %d violations, want 1", len(vs))
	}
	// The exemption never covers files that gvx wrote.
	if vs := boundaryCheck(t, "pkg/sentry/platform/systrap/x_xplat.go", linuxOnly); len(vs) != 1 {
		t.Errorf("tier 2 file with a forbidden import: %d violations, want 1", len(vs))
	}
}

func TestBoundaryUsertrapMayImportTheKernelButNotAHardwareBackend(t *testing.T) {
	t.Parallel()

	m := modulePrefix
	// usertrap is upstream code that reads guest memory through kernel.Task.
	if vs := boundaryCheck(t, "pkg/sentry/platform/systrap/usertrap/usertrap_amd64.go", importLines(m+"pkg/sentry/kernel")); len(vs) != 0 {
		t.Errorf("usertrap importing the kernel flagged: %v", vs)
	}
	if vs := boundaryCheck(t, "pkg/sentry/platform/systrap/usertrap/usertrap_amd64.go", importLines(m+"pkg/sentry/platform/whpx", m+"pkg/sentry/platform/hvf")); len(vs) != 2 {
		t.Errorf("usertrap importing a hardware backend: %d violations, want 2", len(vs))
	}
	if vs := boundaryCheck(t, "pkg/sentry/platform/systrap/usertrap/rewrite_xplat_amd64.go", importLines(m+"pkg/context", m+"pkg/hostarch", m+"pkg/safemem")); len(vs) != 0 {
		t.Errorf("usertrap xplat sibling importing foundation packages flagged: %v", vs)
	}
	if vs := boundaryCheck(t, "pkg/sentry/platform/systrap/usertrap/rewrite_xplat_amd64.go", importLines(m+"pkg/sentry/platform/whpx")); len(vs) != 1 {
		t.Errorf("usertrap xplat sibling importing whpx: %d violations, want 1", len(vs))
	}
	if vs := boundaryCheck(t, "pkg/sentry/platform/systrap/usertrap/rewrite_xplat_amd64.go", importLines(m+"pkg/sentry/kernel")); len(vs) != 1 {
		t.Errorf("usertrap xplat sibling importing kernel: %d violations, want 1", len(vs))
	}
	// The rest of systrap keeps the kernel ban.
	if vs := boundaryCheck(t, "pkg/sentry/platform/systrap/context_queue.go", importLines(m+"pkg/sentry/kernel")); len(vs) != 1 {
		t.Errorf("systrap importing the kernel: %d violations, want 1", len(vs))
	}
}

func TestBoundaryTestExceptionsApplyToTestFilesOnly(t *testing.T) {
	t.Parallel()

	m := modulePrefix
	fixture := importLines(m+"internal/testelf", m+"internal/testimage")
	if vs := boundaryCheck(t, "pkg/gvx/sandbox_test.go", fixture); len(vs) != 0 {
		t.Errorf("fixture imports in pkg/gvx tests flagged: %v", vs)
	}
	if vs := boundaryCheck(t, "pkg/rungvx/main_hw_test.go", fixture); len(vs) != 0 {
		t.Errorf("fixture imports in pkg/rungvx tests flagged: %v", vs)
	}
	if vs := boundaryCheck(t, "pkg/gvx/sandbox.go", fixture); len(vs) != 2 {
		t.Errorf("fixture imports in pkg/gvx production code: %d violations, want 2", len(vs))
	}
	if vs := boundaryCheck(t, "pkg/oci/overlay_test.go", importLines(m+"internal/testimage")); len(vs) != 1 {
		t.Errorf("pkg/oci tests must not gain the fixture exception: %d violations, want 1", len(vs))
	}
}

func TestBoundaryForbiddenWinsOverException(t *testing.T) {
	t.Parallel()

	// pkg/gvx lists pkg/sentry/* as allowed, but pkg/rungvx forbids it even in tests.
	vs := boundaryCheck(t, "pkg/rungvx/main_test.go", importLines(modulePrefix+"pkg/sentry/vfs"))
	if len(vs) != 1 || !strings.Contains(vs[0].Reason, "forbidden") {
		t.Fatalf("violations = %v, want one forbidden-list violation", vs)
	}
}

func TestBoundaryHvcommonIsSharedByBothHardwareBackends(t *testing.T) {
	t.Parallel()

	m := modulePrefix
	for _, file := range []string{"pkg/sentry/platform/whpx/x.go", "pkg/sentry/platform/hvf/x.go", "pkg/sentry/platform/systrap/x_xplat.go"} {
		if vs := boundaryCheck(t, file, importLines(m+"pkg/sentry/platform/hvcommon")); len(vs) != 0 {
			t.Errorf("%s importing hvcommon flagged: %v", file, vs)
		}
	}
	if vs := boundaryCheck(t, "pkg/sentry/fsimpl/hostfs/x.go", importLines(m+"pkg/sentry/platform/hvcommon")); len(vs) != 1 {
		t.Errorf("hostfs importing hvcommon: %d violations, want 1", len(vs))
	}
	// hvcommon holds pure helpers. It never imports a backend.
	for _, backend := range []string{"whpx", "hvf", "systrap"} {
		if vs := boundaryCheck(t, "pkg/sentry/platform/hvcommon/x.go", importLines(m+"pkg/sentry/platform/"+backend)); len(vs) != 1 {
			t.Errorf("hvcommon importing %s: %d violations, want 1", backend, len(vs))
		}
	}
}

func TestBoundaryExt4liteNeverImportsAPlatformBackend(t *testing.T) {
	t.Parallel()

	m := modulePrefix
	if vs := boundaryCheck(t, "pkg/sentry/fsimpl/ext4lite/x.go", importLines(m+"pkg/sentry/vfs", m+"pkg/abi/linux", m+"pkg/fd")); len(vs) != 0 {
		t.Errorf("ext4lite VFS imports flagged: %v", vs)
	}
	if vs := boundaryCheck(t, "pkg/sentry/fsimpl/ext4lite/x.go", importLines(m+"pkg/sentry/platform/whpx")); len(vs) != 1 {
		t.Errorf("ext4lite importing a platform backend: %d violations, want 1", len(vs))
	}
}

func TestBoundaryExt4roFixtureExceptionsApplyToTestFilesOnly(t *testing.T) {
	t.Parallel()

	m := modulePrefix
	fixture := importLines(m+"pkg/hostarch", m+"pkg/sentry/arch")
	if vs := boundaryCheck(t, "pkg/sentry/fsimpl/ext4ro/fixture_test.go", fixture); len(vs) != 0 {
		t.Errorf("ext4ro fixture imports in tests flagged: %v", vs)
	}
	if vs := boundaryCheck(t, "pkg/sentry/fsimpl/ext4ro/filesystem.go", fixture); len(vs) != 2 {
		t.Errorf("ext4ro fixture imports in production code: %d violations, want 2", len(vs))
	}
}

func TestBoundaryAndroidDevicePkgsHaveTierOneRules(t *testing.T) {
	t.Parallel()

	for _, pkg := range androidDevicePkgs {
		if !hasCoveringRule(pkg, Tier1Additive) {
			t.Errorf("androidDevicePkgs lists %s, which has no Tier 1 boundary rule", pkg)
		}
	}
}

func TestBoundaryAllowsOwnSubtreeAndStdlib(t *testing.T) {
	t.Parallel()

	m := modulePrefix
	if vs := boundaryCheck(t, "pkg/netbackend/sub/x.go", importLines(m+"pkg/netbackend", m+"pkg/netbackend/other", "net/http", "unsafe", "C")); len(vs) != 0 {
		t.Errorf("own subtree or stdlib flagged: %v", vs)
	}
	if vs := boundaryCheck(t, "pkg/other/x.go", importLines(m+"pkg/sentry/kernel")); len(vs) != 0 {
		t.Errorf("package without a rule flagged: %v", vs)
	}
}

func TestBoundaryLegacyModulePathIsNormalized(t *testing.T) {
	t.Parallel()

	if vs := boundaryCheck(t, "pkg/oci/pull.go", importLines("gvisor.dev/gvisor/pkg/sentry/kernel")); len(vs) != 1 {
		t.Fatalf("legacy module path import: %d violations, want 1", len(vs))
	}
}

func TestBoundaryRejectsWinHvPlatformLiteral(t *testing.T) {
	t.Parallel()

	body := "package p\n\nvar dll = \"winhvplatform.DLL\"\n"
	for _, file := range []string{"cmd/rungvx/main.go", "pkg/rungvx/main.go", "pkg/netbackend/nat.go"} {
		if vs := boundaryCheck(t, file, body); len(vs) != 1 || !strings.Contains(vs[0].Reason, "literal") {
			t.Errorf("%s: violations = %v, want one literal violation", file, vs)
		}
	}
	if vs := boundaryCheck(t, "pkg/sentry/platform/whpx/whpx_windows.go", body); len(vs) != 0 {
		t.Errorf("whpx may name its own DLL: %v", vs)
	}
}

func TestBoundaryExceptionsNameTheirReason(t *testing.T) {
	t.Parallel()

	for _, list := range [][]importException{boundaryExceptions, boundaryTestExceptions} {
		for _, ex := range list {
			if len(ex.pkgs) == 0 || ex.prefix == "" || len(strings.Fields(ex.reason)) < 3 {
				t.Errorf("exception %+v lacks a package, prefix, or reason", ex)
			}
			for _, p := range ex.pkgs {
				known := false
				for _, rule := range boundaryRules {
					known = known || rule.pkg == p
				}
				if !known {
					t.Errorf("exception for %q matches no boundary rule", p)
				}
			}
		}
	}
}

func TestMatchImportPattern(t *testing.T) {
	t.Parallel()

	cases := []struct {
		pattern, imp string
		want         bool
	}{
		{"pkg/sentry/*", "pkg/sentry", true},
		{"pkg/sentry/*", "pkg/sentry/kernel/auth", true},
		{"pkg/sentry/*", "pkg/sentryx", false},
		{"pkg/fd", "pkg/fd", true},
		{"pkg/fd", "pkg/fd/sub", false},
		{"golang.org/x/arch/*", "golang.org/x/arch/x86/x86asm", true},
	}
	for _, tc := range cases {
		if got := matchImportPattern(tc.pattern, tc.imp); got != tc.want {
			t.Errorf("matchImportPattern(%q, %q) = %v, want %v", tc.pattern, tc.imp, got, tc.want)
		}
	}
}

func TestBoundaryPlatformSharedLibraries(t *testing.T) {
	t.Parallel()

	m := modulePrefix
	for _, file := range []string{"pkg/sentry/platform/whpx/context.go", "pkg/sentry/platform/hvf/context.go"} {
		if vs := boundaryCheck(t, file, importLines(m+"pkg/sentry/platform/interrupt", m+"pkg/ring0/pagetables")); len(vs) != 0 {
			t.Errorf("%s: shared platform libraries flagged: %v", file, vs)
		}
	}
	if vs := boundaryCheck(t, "pkg/sentry/platform/systrap/x_xplat.go", importLines(m+"pkg/ring0/pagetables")); len(vs) != 1 {
		t.Errorf("systrap must not gain pagetables: %d violations, want 1", len(vs))
	}
	if vs := boundaryCheck(t, "pkg/sentry/platform/whpx/stub_test.go", importLines("golang.org/x/arch/x86/x86asm")); len(vs) != 0 {
		t.Errorf("whpx test disassembly flagged: %v", vs)
	}
	if vs := boundaryCheck(t, "pkg/sentry/platform/whpx/stub.go", importLines("golang.org/x/arch/x86/x86asm")); len(vs) != 1 {
		t.Errorf("whpx production code must not import x/arch: %d violations, want 1", len(vs))
	}
}

func TestShimControlInteropImportsStayTestOnly(t *testing.T) {
	t.Parallel()
	imports := importLines("github.com/containerd/containerd/v2/core/runtime/v2", "github.com/containerd/containerd/v2/client", "github.com/containerd/typeurl/v2", "github.com/opencontainers/runtime-spec/specs-go")
	if vs := boundaryCheck(t, "internal/gvxshim/interop_linux_test.go", imports); len(vs) != 0 {
		t.Errorf("upstream interop test imports flagged: %v", vs)
	}
	if vs := boundaryCheck(t, "internal/gvxshim/lifecycle.go", imports); len(vs) != 4 {
		t.Errorf("production interop imports: %d violations, want 4", len(vs))
	}
}

func TestBoundaryNormalizesTheEmbeddedXSysUnix(t *testing.T) {
	const embedded = "z.gfire.dev/gvx/internal/xsys/unix"
	if got := normalizeImport(embedded); got != "golang.org/x/sys/unix" {
		t.Fatalf("normalizeImport(%q) = %q, want the upstream path", embedded, got)
	}
	// A rule that allows x/sys/unix allows the embedded copy, and a rule that
	// does not allow it still refuses the copy.
	if vs := boundaryCheck(t, "pkg/hostlockdown/lockdown_darwin.go", importLines(embedded)); len(vs) != 0 {
		t.Errorf("hostlockdown imports the embedded unix package: %d violations, want 0: %v", len(vs), vs)
	}
	if vs := boundaryCheck(t, "pkg/sentry/platform/whpx/whpx.go", importLines(embedded)); len(vs) != 1 {
		t.Errorf("whpx imports the embedded unix package: %d violations, want 1", len(vs))
	}
}

func TestVerifyBoundariesLiveRepository(t *testing.T) {
	t.Parallel()

	start := time.Now()
	report, err := VerifyBoundaries(BoundaryConfig{RootDir: "../.."})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("VerifyBoundaries(../..) failed: %v", err)
	}
	t.Logf("verified %d files (%d Tier 1 pkgs, %d Tier 2 pkgs) in %v",
		report.VerifiedFiles, len(report.Tier1Packages), len(report.Tier2Packages), elapsed)

	if len(report.Tier1Packages) < 60 {
		t.Errorf("discovered %d Tier 1 packages, want at least 60", len(report.Tier1Packages))
	}
	if len(report.Tier2Packages) < 45 {
		t.Errorf("discovered %d Tier 2 packages, want at least 45", len(report.Tier2Packages))
	}
	if report.VerifiedFiles < 3000 {
		t.Errorf("verified %d Go files, want at least 3000", report.VerifiedFiles)
	}
	if report.SubmoduleFiles["ext"] < 80 {
		t.Errorf("verified %d ext submodule Go files, want at least 80", report.SubmoduleFiles["ext"])
	}
	if report.SubmoduleFiles["tools/shiminterop"] < 1 {
		t.Errorf("verified %d tools/shiminterop Go files, want at least 1", report.SubmoduleFiles["tools/shiminterop"])
	}
	if report.SubmoduleFiles["cmd/gvx-viewer"] < 10 {
		t.Errorf("verified %d cmd/gvx-viewer Go files, want at least 10", report.SubmoduleFiles["cmd/gvx-viewer"])
	}
	if slices.Contains(report.Tier1Packages, "tools/shiminterop") {
		t.Errorf("isolated tools/shiminterop module appeared in root Tier 1 package list")
	}
	for _, pkg := range report.Tier1Packages {
		if inTree(pkg, "ext") {
			t.Errorf("isolated ext module package %q appeared in root Tier 1 package list", pkg)
		}
		if inTree(pkg, "cmd/gvx-viewer") {
			t.Errorf("isolated cmd/gvx-viewer module package %q appeared in root Tier 1 package list", pkg)
		}
	}
	for _, rule := range boundaryRules {
		for _, skip := range rule.skipTrees {
			if !hasCoveringRule(skip, Tier1Additive) && !hasCoveringRule(skip, Tier2Sibling) {
				t.Errorf("skipTrees entry %q on rule %q has no covering rule", skip, rule.pkg)
			}
		}
	}
	for _, pkg := range append(slices.Clone(report.Tier1Packages), report.Tier2Packages...) {
		if strings.Contains(pkg, "testdata") {
			t.Errorf("testdata directory %q appeared in discovered packages", pkg)
		}
	}
	for _, rule := range boundaryRules {
		if rule.tier == Tier2Sibling && !slices.Contains(report.Tier2Packages, rule.pkg) {
			t.Errorf("stale Tier 2 rule %q matches no discovered Tier 2 package", rule.pkg)
		}
	}
}

func TestVerifyBoundariesFailsClosedOnUncoveredPackages(t *testing.T) {
	t.Parallel()

	upstream := &UpstreamTree{
		SHA: testSHA,
		Files: map[string][]byte{
			"pkg/rand/rng.go":                 []byte("package rand\n"),
			"pkg/sentry/kernel/kernel.go":     []byte("package kernel\n"),
			"pkg/sentry/kernel/msgqueue/m.go": []byte("package msgqueue\n"),
			"pkg/sync/mutex.go":               []byte("package sync\n"),
			"tools/checklocks/analyzer.go":    []byte("package checklocks\n"),
		},
	}

	cases := []struct {
		name     string
		files    map[string]string
		wantPkg  string
		wantTier IsolationTier
	}{
		{
			name:     "unlisted Tier 1 package under internal",
			files:    map[string]string{"internal/unlistedprobe/probe.go": "package unlistedprobe\n"},
			wantPkg:  "internal/unlistedprobe",
			wantTier: Tier1Additive,
		},
		{
			name:     "unlisted Tier 1 command under cmd",
			files:    map[string]string{"cmd/unlistedcli/main.go": "package main\n"},
			wantPkg:  "cmd/unlistedcli",
			wantTier: Tier1Additive,
		},
		{
			name:     "unlisted Tier 1 subpackage under pkg/gvx",
			files:    map[string]string{"pkg/gvx/unlistedsub/sub.go": "package unlistedsub\n"},
			wantPkg:  "pkg/gvx/unlistedsub",
			wantTier: Tier1Additive,
		},
		{
			name:     "purely additive Tier 1 package outside tier1Prefixes and upstream",
			files:    map[string]string{"pkg/unlistedadditive/add.go": "package unlistedadditive\n"},
			wantPkg:  "pkg/unlistedadditive",
			wantTier: Tier1Additive,
		},
		{
			name: "unlisted Tier 2 xplat sibling in shared upstream package",
			files: map[string]string{
				"pkg/rand/rng.go":       "package rand\n",
				"pkg/rand/rng_xplat.go": "package rand\n",
			},
			wantPkg:  "pkg/rand",
			wantTier: Tier2Sibling,
		},
		{
			name: "unlisted Tier 2 windows sibling under parent subtree rule",
			files: map[string]string{
				"pkg/sentry/kernel/msgqueue/m.go":         "package msgqueue\n",
				"pkg/sentry/kernel/msgqueue/m_windows.go": "package msgqueue\n",
			},
			wantPkg:  "pkg/sentry/kernel/msgqueue",
			wantTier: Tier2Sibling,
		},
		{
			name: "windows arm64 only Tier 1 package discovered across five targets",
			files: map[string]string{
				"internal/winarmonly/only.go": "//go:build windows && arm64\n\npackage winarmonly\n",
			},
			wantPkg:  "internal/winarmonly",
			wantTier: Tier1Additive,
		},
		{
			name: "darwin arm64 only Tier 2 sibling discovered across five targets",
			files: map[string]string{
				"pkg/rand/rng.go":        "package rand\n",
				"pkg/rand/rng_darwin.go": "//go:build darwin && arm64\n\npackage rand\n",
			},
			wantPkg:  "pkg/rand",
			wantTier: Tier2Sibling,
		},
		{
			name: "linux cgo only Tier 1 package discovered across cgo states",
			files: map[string]string{
				"internal/cgonly/only.go": "//go:build linux && cgo\n\npackage cgonly\n",
			},
			wantPkg:  "internal/cgonly",
			wantTier: Tier1Additive,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			for rel, body := range tc.files {
				writeTestFile(t, root, rel, body)
			}
			_, err := VerifyBoundaries(BoundaryConfig{RootDir: root, Upstream: upstream})
			if !errors.Is(err, errUncoveredPackage) {
				t.Fatalf("VerifyBoundaries err = %v, want %v", err, errUncoveredPackage)
			}
			var uncov UncoveredPackageError
			if !errors.As(err, &uncov) {
				t.Fatalf("err %v does not unwrap to UncoveredPackageError", err)
			}
			if uncov.Package != tc.wantPkg || uncov.Tier != tc.wantTier {
				t.Fatalf("got uncovered %+v, want Package=%q Tier=%v", uncov, tc.wantPkg, tc.wantTier)
			}
			if !strings.Contains(err.Error(), tc.wantPkg) {
				t.Fatalf("error %q omits package path %q", err.Error(), tc.wantPkg)
			}
		})
	}

	t.Run("RunAudit fails closed on uncovered package", func(t *testing.T) {
		t.Parallel()
		_, err := auditFixture{
			upstream: baseUpstream(),
			repo:     with(cleanRepo(), "pkg/unlistedadditive/add.go", "package unlistedadditive\n"),
		}.run(t)
		if !errors.Is(err, errUncoveredPackage) || !strings.Contains(err.Error(), "pkg/unlistedadditive") {
			t.Fatalf("RunAudit err = %v, want errUncoveredPackage naming pkg/unlistedadditive", err)
		}
	})

	t.Run("ignored files testdata isolated modules and test-only siblings pass", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		for rel, body := range map[string]string{
			"internal/unlistedignored/ig.go":          "//go:build ignore\n\npackage main\n",
			"pkg/sync/testdata/unlisted/fixture.go":   "package unlisted\n",
			"docs/probes/submod/go.mod":               "module submod\n\ngo 1.27.4\n",
			"docs/probes/submod/main.go":              "package main\n",
			"tools/shiminterop/go.mod":                "module z.gfire.dev/gvx/tools/shiminterop\n\ngo 1.27.4\n",
			"tools/shiminterop/interop_linux_test.go": "package shiminterop\n",
			"ext/go.mod":                   "module z.gfire.dev/gvx/ext\n\ngo 1.27.4\n",
			"ext/cmd/rungvx/main.go":       "package main\n",
			"pkg/rand/rng.go":              "package rand\n",
			"pkg/rand/rng_xplat_test.go":   "package rand\n",
			"tools/checklocks/analyzer.go": "package checklocks\n",
		} {
			writeTestFile(t, root, rel, body)
		}
		report, err := VerifyBoundaries(BoundaryConfig{RootDir: root, Upstream: upstream})
		if err != nil {
			t.Fatalf("VerifyBoundaries returned unexpected error: %v", err)
		}
		if len(report.Tier1Packages) != 0 || len(report.Tier2Packages) != 0 {
			t.Fatalf("unexpected discovered packages: tier1=%v tier2=%v", report.Tier1Packages, report.Tier2Packages)
		}
		if report.SubmoduleFiles["ext"] != 1 || report.SubmoduleFiles["tools/shiminterop"] != 1 {
			t.Fatalf("SubmoduleFiles = %v, want ext=1 and tools/shiminterop=1", report.SubmoduleFiles)
		}
	})

	t.Run("isolated viewer submodule enforces no root imports", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTestFile(t, root, "cmd/gvx-viewer/go.mod", "module z.gfire.dev/gvx/cmd/gvx-viewer\n\ngo 1.27.5\n")
		writeTestFile(t, root, "cmd/gvx-viewer/ctrl/client.go", importLines(modulePrefix+"pkg/gvx/control"))
		if _, err := VerifyBoundaries(BoundaryConfig{RootDir: root, Upstream: upstream}); !errors.Is(err, errForbiddenImport) {
			t.Fatalf("VerifyBoundaries(cmd/gvx-viewer importing pkg/gvx/control) err = %v, want %v", err, errForbiddenImport)
		}
	})
}

func TestVerifyBoundariesEnforcesArchitecturalRules(t *testing.T) {
	t.Parallel()

	m := modulePrefix
	forbiddenCases := []struct {
		name string
		file string
		imp  string
	}{
		{"gvxshim importing pkg/gvx", "internal/gvxshim/service.go", m + "pkg/gvx"},
		{"gvxshim importing pkg/sentry", "internal/gvxshim/service.go", m + "pkg/sentry/kernel"},
		{"gvxshim importing pkg/hostlockdown", "internal/gvxshim/service.go", m + "pkg/hostlockdown"},
		{"gvxshim importing upstream runsc", "internal/gvxshim/service.go", m + "runsc/boot"},
		{"shim binary importing pkg/gvx", "cmd/containerd-shim-gvx-v2/main.go", m + "pkg/gvx"},
		{"shim binary importing pkg/sentry", "cmd/containerd-shim-gvx-v2/main.go", m + "pkg/sentry/kernel"},
		{"shim binary importing pkg/hostlockdown", "cmd/containerd-shim-gvx-v2/main.go", m + "pkg/hostlockdown"},
		{"pkg/gvx importing internal/gvxshim", "pkg/gvx/sandbox.go", m + "internal/gvxshim"},
		{"pkg/gvx importing cmd/rungvx", "pkg/gvx/sandbox.go", m + "cmd/rungvx"},
		{"pkg/gvx importing pkg/rungvx", "pkg/gvx/sandbox.go", m + "pkg/rungvx"},
		{"pkg/gvx importing pkg/gvx/exttest", "pkg/gvx/sandbox.go", m + "pkg/gvx/exttest"},
		{"pkg/rungvx importing pkg/gvx/exttest", "pkg/rungvx/run.go", m + "pkg/gvx/exttest"},
		{"ext production importing pkg/gvx/exttest", "ext/extensions/gpu/plugin.go", m + "pkg/gvx/exttest"},
		{"pkg/hostlockdown importing pkg/gvx", "pkg/hostlockdown/lockdown.go", m + "pkg/gvx"},
		{"pkg/hostlockdown importing pkg/sentry", "pkg/hostlockdown/lockdown.go", m + "pkg/sentry/kernel"},
		{"pkg/hostlockdown importing pkg/tcpip", "pkg/hostlockdown/lockdown.go", m + "pkg/tcpip"},
		{"pkg/hostlockdown importing pkg/oci", "pkg/hostlockdown/lockdown.go", m + "pkg/oci"},
		{"pkg/hostlockdown importing pkg/netbackend", "pkg/hostlockdown/lockdown.go", m + "pkg/netbackend"},
		{"pkg/netbackend importing pkg/sentry/kernel", "pkg/netbackend/nat.go", m + "pkg/sentry/kernel"},
		{"pkg/netbackend importing pkg/gvx", "pkg/netbackend/nat.go", m + "pkg/gvx"},
		{"pkg/netbackend importing cmd/rungvx", "pkg/netbackend/nat.go", m + "cmd/rungvx"},
		{"pkg/oci importing google.golang.org/grpc", "pkg/oci/pull.go", "google.golang.org/grpc"},
		{"pkg/oci importing containerd", "pkg/oci/pull.go", "github.com/containerd/containerd/v2/client"},
		{"pkg/oci importing go.opentelemetry.io", "pkg/oci/pull.go", "go.opentelemetry.io/otel"},
		{"pkg/oci importing k8s.io", "pkg/oci/pull.go", "k8s.io/apimachinery/pkg/apis/meta/v1"},
		{"pkg/oci importing pkg/sentry", "pkg/oci/pull.go", m + "pkg/sentry/kernel"},
		{"pkg/oci importing pkg/gvx", "pkg/oci/pull.go", m + "pkg/gvx"},
		{"pkg/ipset importing pkg/sentry", "pkg/ipset/ipset.go", m + "pkg/sentry/kernel"},
		{"pkg/ipset importing pkg/gvx", "pkg/ipset/ipset.go", m + "pkg/gvx"},
		{"pkg/tcpip/link/vxlan importing pkg/sentry", "pkg/tcpip/link/vxlan/vxlan.go", m + "pkg/sentry/kernel"},
		{"pkg/tcpip/link/wgtun importing pkg/gvx", "pkg/tcpip/link/wgtun/wgtun.go", m + "pkg/gvx"},
		{"hvcommon importing pkg/gvx", "pkg/sentry/platform/hvcommon/arm64.go", m + "pkg/gvx"},
		{"hvf importing pkg/oci", "pkg/sentry/platform/hvf/hvf.go", m + "pkg/oci"},
		{"whpx importing pkg/netbackend", "pkg/sentry/platform/whpx/whpx.go", m + "pkg/netbackend"},
		{"runtime pkg importing tools", "pkg/sync/mutex.go", m + "tools/upstream"},
		{"runtime pkg importing e2e", "pkg/sentry/vfs/vfs.go", m + "e2e"},
		{"runtime pkg importing cmd", "pkg/sentry/vfs/vfs.go", m + "cmd/rungvx"},
		{"pkg/sync xplat sibling importing pkg/sentry/kernel", "pkg/sync/futex_xplat.go", m + "pkg/sentry/kernel"},
		{"pkg/ring0 windows sibling importing pkg/sentry/arch", "pkg/ring0/bluepill_windows.go", m + "pkg/sentry/arch"},
		{"Tier 2 sibling importing pkg/gvx", "pkg/sentry/mm/mm_xplat.go", m + "pkg/gvx"},
		{"Tier 2 sibling importing pkg/oci", "pkg/sentry/mm/mm_xplat.go", m + "pkg/oci"},
		{"Tier 2 sibling importing pkg/netbackend", "pkg/sentry/mm/mm_xplat.go", m + "pkg/netbackend"},
		{"Tier 2 sibling importing pkg/hostlockdown", "pkg/sentry/mm/mm_xplat.go", m + "pkg/hostlockdown"},
		{"Tier 2 sibling importing internal/gvxshim", "pkg/sentry/mm/mm_xplat.go", m + "internal/gvxshim"},
		{"Tier 2 sibling importing cmd", "pkg/sentry/mm/mm_xplat.go", m + "cmd/rungvx"},
	}

	for _, tc := range forbiddenCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			if ClassifyFile(tc.file) == Tier2Sibling {
				writeTestFile(t, root, filepath.ToSlash(filepath.Join(filepath.Dir(tc.file), "upstream.go")), "package p\n")
			}
			if inTree(path.Dir(tc.file), "ext") {
				writeTestFile(t, root, "ext/go.mod", "module z.gfire.dev/gvx/ext\n\ngo 1.27.4\n")
			}
			writeTestFile(t, root, tc.file, importLines(tc.imp))
			_, err := VerifyBoundaries(BoundaryConfig{RootDir: root})
			if !errors.Is(err, errForbiddenImport) {
				t.Fatalf("VerifyBoundaries(%s importing %s) err = %v, want %v", tc.file, tc.imp, err, errForbiddenImport)
			}
		})
	}

	t.Run("netbackend allows leaf pkg/gvx/tuning and Tier 3 ring0 allows pkg/sentry/arch", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTestFile(t, root, "pkg/netbackend/nat.go", importLines(m+"pkg/gvx/tuning"))
		writeTestFile(t, root, "pkg/ring0/defs.go", importLines(m+"pkg/sentry/arch"))
		writeTestFile(t, root, "pkg/ring0/bluepill_windows.go", "package p\n")
		if _, err := VerifyBoundaries(BoundaryConfig{RootDir: root}); err != nil {
			t.Fatalf("VerifyBoundaries returned unexpected error: %v", err)
		}
	})
}

func TestVerifyBoundariesAuditsExtSubmoduleWithGoMod(t *testing.T) {
	t.Parallel()

	m := modulePrefix
	const extGoMod = "module z.gfire.dev/gvx/ext\n\ngo 1.27.4\n"

	forbiddenCases := []struct {
		name      string
		file      string
		extraFile string
		imp       string
	}{
		{name: "ext plugin importing exttest", file: "ext/extensions/gpu/plugin.go", imp: m + "pkg/gvx/exttest"},
		{name: "ext plugin importing gpurendertest", file: "ext/extensions/gpu/plugin.go", imp: m + "ext/extensions/gpu/client/gpurendertest"},
		{name: "ext plugin importing kernel", file: "ext/extensions/gpu/plugin.go", imp: m + "pkg/sentry/kernel"},
		{name: "ext plugin importing hostlockdown", file: "ext/extensions/gpu/plugin.go", imp: m + "pkg/hostlockdown"},
		{name: "ext plugin importing internal", file: "ext/extensions/gpu/plugin.go", imp: m + "internal/hvtest"},
		{name: "ext plugin importing internal xsys unix", file: "ext/extensions/gpu/plugin.go", imp: m + "internal/xsys/unix"},
		{name: "ext plugin importing platform hvf", file: "ext/extensions/gpu/plugin.go", imp: m + "pkg/sentry/platform/hvf"},
		{name: "ext cmd importing kernel", file: "ext/cmd/rungvx/main.go", imp: m + "pkg/sentry/kernel"},
		{name: "ext gpuproto prod importing linux errno", file: "ext/extensions/gpu/gpuproto/api.go", imp: m + "pkg/abi/linux/errno"},
		{name: "nested go.mod inside ext importing kernel", file: "ext/extensions/foo/foo.go", extraFile: "ext/extensions/foo/go.mod", imp: m + "pkg/sentry/kernel"},
		{name: "virtgpu prod importing platform hvf", file: "ext/extensions/gpu/virtgpu/blob.go", imp: m + "pkg/sentry/platform/hvf"},
		{name: "virtgpu prod importing platform", file: "ext/extensions/gpu/virtgpu/blob.go", imp: m + "pkg/sentry/platform"},
		{name: "virtgpu prod importing pkg/gvx", file: "ext/extensions/gpu/virtgpu/blob.go", imp: m + "pkg/gvx"},
		{name: "virtgpu prod importing pkg/gvx/control", file: "ext/extensions/gpu/virtgpu/blob.go", imp: m + "pkg/gvx/control"},
		{name: "virtgpu prod importing pkg/gvx/tuning", file: "ext/extensions/gpu/virtgpu/blob.go", imp: m + "pkg/gvx/tuning"},
		{name: "virtgpu prod importing pkg/rungvx", file: "ext/extensions/gpu/virtgpu/blob.go", imp: m + "pkg/rungvx"},
		{name: "virtgpu prod importing exttest", file: "ext/extensions/gpu/virtgpu/blob.go", imp: m + "pkg/gvx/exttest"},
		{name: "virtgpu prod importing sentry mm", file: "ext/extensions/gpu/virtgpu/blob.go", imp: m + "pkg/sentry/mm"},
		{name: "virtgpu prod importing kernel pipe", file: "ext/extensions/gpu/virtgpu/blob.go", imp: m + "pkg/sentry/kernel/pipe"},
		{name: "virtgpu prod importing client", file: "ext/extensions/gpu/virtgpu/blob.go", imp: m + "ext/extensions/gpu/client"},
		{name: "virtgpu prod importing gpurendertest", file: "ext/extensions/gpu/virtgpu/blob.go", imp: m + "ext/extensions/gpu/client/gpurendertest"},
		{name: "virtgpu prod importing unix", file: "ext/extensions/gpu/virtgpu/blob.go", imp: "golang.org/x/sys/unix"},
		{name: "virtgpu test importing internal xsys unix", file: "ext/extensions/gpu/virtgpu/blob_darwin_test.go", imp: m + "internal/xsys/unix"},
		{name: "virtgpu test importing platform whpx", file: "ext/extensions/gpu/virtgpu/blob_test.go", imp: m + "pkg/sentry/platform/whpx"},
		{name: "virtgpu test importing hostlockdown", file: "ext/extensions/gpu/virtgpu/blob_test.go", imp: m + "pkg/hostlockdown"},
		{name: "virtgpu test importing pkg/gvx", file: "ext/extensions/gpu/virtgpu/blob_test.go", imp: m + "pkg/gvx"},
		{name: "virtgpu test importing internal", file: "ext/extensions/gpu/virtgpu/blob_test.go", imp: m + "internal/hvtest"},
		{name: "virtgpu subpkg prod importing platform", file: "ext/extensions/gpu/virtgpu/sub/x.go", imp: m + "pkg/sentry/platform/hvf"},
	}
	for _, tc := range forbiddenCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeTestFile(t, root, "ext/go.mod", extGoMod)
			if tc.extraFile != "" {
				writeTestFile(t, root, tc.extraFile, "module z.gfire.dev/gvx/ext/extensions/foo\n\ngo 1.27.4\n")
			}
			writeTestFile(t, root, tc.file, importLines(tc.imp))
			_, err := VerifyBoundaries(BoundaryConfig{RootDir: root})
			if !errors.Is(err, errForbiddenImport) {
				t.Fatalf("VerifyBoundaries(%s importing %s) err = %v, want %v", tc.file, tc.imp, err, errForbiddenImport)
			}
		})
	}

	t.Run("valid ext files pass without entering root Tier 1 packages", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTestFile(t, root, "ext/go.mod", extGoMod)
		writeTestFile(t, root, "ext/extensions/gpu/plugin.go", importLines(m+"pkg/gvx", m+"pkg/fd", "golang.org/x/sys/unix"))
		writeTestFile(t, root, "ext/e2e/gpu_test.go", importLines(m+"pkg/gvx", m+"pkg/gvx/exttest"))
		writeTestFile(t, root, "ext/extensions/gpu/virtgpu/execbuffer.go", importLines(m+"ext/extensions/gpu/gpuproto", m+"pkg/sentry/kernel", m+"pkg/sentry/vfs"))
		writeTestFile(t, root, "ext/extensions/gpu/virtgpu/blob_hvf_darwin_test.go", importLines(m+"ext/extensions/gpu/client", m+"ext/extensions/gpu/client/gpurendertest", m+"pkg/gvx/exttest", m+"pkg/sentry/platform", m+"pkg/sentry/platform/hvf", m+"pkg/sentry/mm", m+"pkg/memutil", "golang.org/x/sys/unix"))
		report, err := VerifyBoundaries(BoundaryConfig{RootDir: root})
		if err != nil {
			t.Fatalf("VerifyBoundaries returned unexpected error: %v", err)
		}
		if report.VerifiedFiles != 4 || report.SubmoduleFiles["ext"] != 4 {
			t.Fatalf("VerifiedFiles=%d SubmoduleFiles=%v, want 4", report.VerifiedFiles, report.SubmoduleFiles)
		}
		if len(report.Tier1Packages) != 0 || len(report.Tier2Packages) != 0 {
			t.Fatalf("ext submodule leaked into root packages: tier1=%v tier2=%v", report.Tier1Packages, report.Tier2Packages)
		}
	})

	t.Run("uncovered package inside audited submodule fails closed", func(t *testing.T) {
		t.Parallel()
		rulesWithGap := []importRule{
			{
				pkg:       "ext",
				tier:      Tier1Additive,
				subtree:   true,
				skipTrees: []string{"ext/extensions/unlisted"},
			},
		}
		errs := verifySubmoduleCoverage(map[string]struct{}{
			"ext/extensions/gpu":      {},
			"ext/extensions/unlisted": {},
		}, rulesWithGap)
		err := errors.Join(errs...)
		if !errors.Is(err, errUncoveredPackage) {
			t.Fatalf("verifySubmoduleCoverage(skipTrees gap) err = %v, want %v", err, errUncoveredPackage)
		}
		var uncov UncoveredPackageError
		if !errors.As(err, &uncov) || uncov.Package != "ext/extensions/unlisted" || uncov.Tier != Tier1Additive {
			t.Fatalf("got uncovered %+v, want Package=ext/extensions/unlisted Tier=Tier1Additive", uncov)
		}
	})
}
