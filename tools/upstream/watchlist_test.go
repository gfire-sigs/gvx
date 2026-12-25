package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestGroupWatchlistHitsOrderAndExactFileMatch(t *testing.T) {
	t.Parallel()

	grouped := GroupWatchlistHits([]string{
		"runsc/cmd/tar.go",
		"pkg/sentry/kernel/timekeeper_state.go",
		"pkg/sentry/platform/systrap/systrap.go",
		"runsc/boot/filter/config/config.go",
		"pkg/sentry/mm/vma.go",
		"pkg/sentry/pgalloc/pgalloc.go",
		"pkg/sentry/state/stateio/stateio.go",
		"pkg/sentry/kernel/timekeeper.go",
		"pkg/tcpip/transport/tcp/snd.go",
		"pkg/tcpip/stack/stack.go",
		"pkg/tcpip/link/veth/veth.go",
		"pkg/sentry/socket/netfilter/netfilter.go",
		"pkg/sentry/socket/netlink/socket.go",
		"pkg/sentry/devices/tundev/tundev.go",
		"pkg/sentry/fsimpl/overlay/overlay.go",
		"pkg/sentry/fsimpl/erofs/erofs.go",
		"pkg/sentry/fsimpl/memxattr/xattr.go",
		"pkg/sentry/fsimpl/proc/tasks_sys.go",
		"pkg/sentry/fsimpl/sys/sys.go",
		"pkg/sentry/fsimpl/cgroup2fs/cgroup.go",
		"./pkg/sentry/vfs/mount.go",
		"pkg/sentry/vfs/mount.go",
	})

	wantDomains := []string{"vfs-security", "netstack-core", "time-clock", "mm-pgalloc", "systrap-seccomp"}
	if len(grouped) != len(wantDomains) {
		t.Fatalf("GroupWatchlistHits len = %d, want %d (%+v)", len(grouped), len(wantDomains), grouped)
	}
	for i, wantDomain := range wantDomains {
		if grouped[i].Domain != wantDomain {
			t.Errorf("grouped[%d].Domain = %q, want %q", i, grouped[i].Domain, wantDomain)
		}
		if grouped[i].AuditTargets == "" {
			t.Errorf("grouped[%d] has empty AuditTargets", i)
		}
	}
	wantVFS := []string{
		"pkg/sentry/fsimpl/cgroup2fs/cgroup.go",
		"pkg/sentry/fsimpl/erofs/erofs.go",
		"pkg/sentry/fsimpl/memxattr/xattr.go",
		"pkg/sentry/fsimpl/overlay/overlay.go",
		"pkg/sentry/fsimpl/proc/tasks_sys.go",
		"pkg/sentry/fsimpl/sys/sys.go",
		"pkg/sentry/vfs/mount.go",
	}
	if !slices.Equal(grouped[0].Files, wantVFS) {
		t.Errorf("vfs-security files = %v, want %v", grouped[0].Files, wantVFS)
	}
	wantNet := []string{
		"pkg/sentry/devices/tundev/tundev.go",
		"pkg/sentry/socket/netfilter/netfilter.go",
		"pkg/sentry/socket/netlink/socket.go",
		"pkg/tcpip/link/veth/veth.go",
		"pkg/tcpip/stack/stack.go",
		"pkg/tcpip/transport/tcp/snd.go",
	}
	if !slices.Equal(grouped[1].Files, wantNet) {
		t.Errorf("netstack-core files = %v, want %v", grouped[1].Files, wantNet)
	}
	if !slices.Equal(grouped[2].Files, []string{"pkg/sentry/kernel/timekeeper.go"}) {
		t.Errorf("time-clock files = %v, want exact timekeeper.go only", grouped[2].Files)
	}
	wantMM := []string{
		"pkg/sentry/mm/vma.go",
		"pkg/sentry/pgalloc/pgalloc.go",
		"pkg/sentry/state/stateio/stateio.go",
	}
	if !slices.Equal(grouped[3].Files, wantMM) {
		t.Errorf("mm-pgalloc files = %v, want %v", grouped[3].Files, wantMM)
	}
}

func TestFilterWatchlistPathsAndPrintNotice(t *testing.T) {
	t.Parallel()

	got := FilterWatchlistPaths([]string{
		"./pkg/sentry/vfs/options.go",
		"pkg/sentry/vfs/options.go",
		"pkg/sentry/kernel/auth/user_namespace.go",
		"pkg/tcpip/tcpip.go",
		"runsc/cmd/tar.go",
		"",
	})
	want := []string{
		"pkg/sentry/kernel/auth/user_namespace.go",
		"pkg/sentry/vfs/options.go",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("FilterWatchlistPaths = %v, want %v", got, want)
	}

	var buf bytes.Buffer
	printWatchlistNotice(&buf, nil)
	if buf.Len() != 0 {
		t.Fatalf("printWatchlistNotice(nil) wrote %q, want empty", buf.String())
	}

	printWatchlistNotice(&buf, got)
	out := buf.String()
	for _, needle := range []string{
		"2 upstream file(s) changed across 1 domain(s)",
		"domain vfs-security",
		"watchlist: pkg/sentry/vfs/options.go",
		"watchlist: pkg/sentry/kernel/auth/user_namespace.go",
	} {
		if !strings.Contains(out, needle) {
			t.Fatalf("printWatchlistNotice output %q missing %q", out, needle)
		}
	}
}

func TestAdvisoryRunscPolicyAndE2EImagesHelpers(t *testing.T) {
	t.Parallel()

	policy := FilterRunscPolicyPaths([]string{
		"./runsc/boot/network.go",
		"runsc/boot/network.go",
		"runsc/boot/limits.go",
		"runsc/boot/loader.go",
		"runsc/cmd/tar.go",
	})
	wantPolicy := []string{"runsc/boot/limits.go", "runsc/boot/network.go"}
	if !slices.Equal(policy, wantPolicy) {
		t.Fatalf("FilterRunscPolicyPaths = %v, want %v", policy, wantPolicy)
	}

	if HasE2EImagesTrigger([]string{"runsc/cmd/tar.go", "pkg/sentry/vfs/mount.go"}) {
		t.Fatalf("HasE2EImagesTrigger returned true for non-k3s paths")
	}
	for _, triggerPath := range []string{
		"pkg/sentry/fsimpl/sys/sys.go",
		"pkg/sentry/fsimpl/cgroup2fs/memory.go",
		"pkg/sentry/socket/netfilter/netfilter.go",
		"pkg/sentry/socket/netlink/route/protocol.go",
	} {
		if !HasE2EImagesTrigger([]string{triggerPath}) {
			t.Errorf("HasE2EImagesTrigger(%q) = false, want true", triggerPath)
		}
	}
}
