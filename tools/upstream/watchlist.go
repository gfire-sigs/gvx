package main

import (
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
)

// WatchlistDomain groups upstream subtrees whose semantic or security contract
// changes can affect gvx extensions without causing compile errors.
type WatchlistDomain struct {
	Name         string   `json:"name"`
	Prefixes     []string `json:"-"`
	AuditTargets string   `json:"audit_targets"`
}

// WatchlistDomainHit holds sorted watchlist paths matched under one domain.
type WatchlistDomainHit struct {
	Domain       string   `json:"domain"`
	AuditTargets string   `json:"audit_targets"`
	Files        []string `json:"files"`
}

// semanticWatchlistDomains lists upstream domains in canonical reporting order.
// Directory prefixes end with "/"; file prefixes match the exact path.
var semanticWatchlistDomains = []WatchlistDomain{
	{
		Name: "vfs-security",
		Prefixes: []string{
			"pkg/sentry/vfs/",
			"pkg/sentry/kernel/auth/",
			"pkg/sentry/fsimpl/tmpfs/",
			"pkg/sentry/fsimpl/memxattr/",
			"pkg/sentry/fsimpl/overlay/",
			"pkg/sentry/fsimpl/erofs/",
			"pkg/sentry/fsimpl/proc/",
			"pkg/sentry/fsimpl/sys/",
			"pkg/sentry/fsimpl/cgroup2fs/",
		},
		AuditTargets: "hostfs, ext4lite, rpcfs, overlay, erofs, proc, sys, cgroup2fs, pkg/sentry/fsimpl/fsutilx/vfs_parity_test.go",
	},
	{
		Name: "netstack-core",
		Prefixes: []string{
			"pkg/tcpip/stack/",
			"pkg/tcpip/transport/tcp/",
			"pkg/tcpip/link/tun/",
			"pkg/tcpip/link/veth/",
			"pkg/sentry/socket/netstack/",
			"pkg/sentry/inet/",
			"pkg/sentry/socket/netfilter/",
			"pkg/sentry/socket/netlink/",
			"pkg/sentry/devices/tundev/",
		},
		AuditTargets: "netbackend, vxlan, wgtun, netfilter, netlink, bridge, tundev, child-netns C/R",
	},
	{
		Name: "time-clock",
		Prefixes: []string{
			"pkg/sentry/time/",
			"pkg/sentry/kernel/timekeeper.go",
		},
		AuditTargets: "prime_xplat.go, timekeeper_s2idle_xplat.go, host clocks",
	},
	{
		Name: "mm-pgalloc",
		Prefixes: []string{
			"pkg/sentry/pgalloc/",
			"pkg/sentry/mm/",
			"pkg/sentry/state/stateio/",
		},
		AuditTargets: "whpx, hvf, winsystrap, 16 KiB sub-block accounting, stateio writers",
	},
	{
		Name: "systrap-seccomp",
		Prefixes: []string{
			"pkg/sentry/platform/systrap/",
			"runsc/boot/filter/",
		},
		AuditTargets: "winsystrap, 16 KiB sub-blocks, nested sentry, pkg/gvx/syscallfilter_linux.go, lockdownprobe",
	},
}

// runscPolicyFiles lists unlinked upstream sandbox policy files whose changes
// are surfaced as advisory backport notices without promoting triage rings.
var runscPolicyFiles = []string{
	"runsc/boot/limits.go",
	"runsc/boot/network.go",
}

// e2eImagesTriggerPrefixes lists subtrees whose upstream changes have caused
// K3s/cAdvisor/CNI regressions that only surface in e2e-images.yml.
var e2eImagesTriggerPrefixes = []string{
	"pkg/sentry/fsimpl/sys/",
	"pkg/sentry/fsimpl/cgroup2fs/",
	"pkg/sentry/socket/netfilter/",
	"pkg/sentry/socket/netlink/",
}

func matchWatchlistPrefix(cleanPath, prefix string) bool {
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(cleanPath, prefix)
	}
	return cleanPath == prefix
}

func matchWatchlistDomain(relPath string) (int, bool) {
	clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(relPath)), "./")
	if clean == "" {
		return -1, false
	}
	for i, domain := range semanticWatchlistDomains {
		for _, prefix := range domain.Prefixes {
			if matchWatchlistPrefix(clean, prefix) {
				return i, true
			}
		}
	}
	return -1, false
}

// isWatchlistPath reports whether slash-normalized relPath falls under any
// semantic parity watchlist domain.
func isWatchlistPath(relPath string) bool {
	_, ok := matchWatchlistDomain(relPath)
	return ok
}

// FilterWatchlistPaths returns the sorted, deduplicated subset of paths that
// belong to any semantic parity watchlist domain.
func FilterWatchlistPaths(paths []string) []string {
	var hits []string
	for _, p := range paths {
		clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "./")
		if clean != "" && isWatchlistPath(clean) {
			hits = append(hits, clean)
		}
	}
	slices.Sort(hits)
	return slices.Compact(hits)
}

// FilterRunscPolicyPaths returns sorted, deduplicated advisory paths matching
// upstream runsc sandbox default policy files.
func FilterRunscPolicyPaths(paths []string) []string {
	hits := make([]string, 0)
	for _, p := range paths {
		clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "./")
		if clean != "" && slices.Contains(runscPolicyFiles, clean) {
			hits = append(hits, clean)
		}
	}
	slices.Sort(hits)
	return slices.Compact(hits)
}

// HasE2EImagesTrigger reports whether any path falls under a subtree that
// warrants dispatching e2e-images.yml before merge.
func HasE2EImagesTrigger(paths []string) bool {
	for _, p := range paths {
		clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "./")
		if clean == "" {
			continue
		}
		for _, prefix := range e2eImagesTriggerPrefixes {
			if matchWatchlistPrefix(clean, prefix) {
				return true
			}
		}
	}
	return false
}

// GroupWatchlistHits classifies paths by domain in canonical declaration order,
// omitting domains with zero hits and sorting/deduplicating files per domain.
func GroupWatchlistHits(paths []string) []WatchlistDomainHit {
	perDomain := make([][]string, len(semanticWatchlistDomains))
	for _, p := range paths {
		clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "./")
		if clean == "" {
			continue
		}
		if idx, ok := matchWatchlistDomain(clean); ok {
			perDomain[idx] = append(perDomain[idx], clean)
		}
	}
	hits := make([]WatchlistDomainHit, 0)
	for i, files := range perDomain {
		if len(files) == 0 {
			continue
		}
		slices.Sort(files)
		files = slices.Compact(files)
		d := semanticWatchlistDomains[i]
		hits = append(hits, WatchlistDomainHit{
			Domain:       d.Name,
			AuditTargets: d.AuditTargets,
			Files:        files,
		})
	}
	return hits
}

func printWatchlistNotice(w io.Writer, hits []string) {
	grouped := GroupWatchlistHits(hits)
	if len(grouped) == 0 {
		return
	}
	total := 0
	for _, g := range grouped {
		total += len(g.Files)
	}
	fmt.Fprintf(w, "semantic parity watchlist: %d upstream file(s) changed across %d domain(s):\n", total, len(grouped))
	for _, g := range grouped {
		fmt.Fprintf(w, "  domain %s (audit: %s):\n", g.Domain, g.AuditTargets)
		for _, p := range g.Files {
			fmt.Fprintf(w, "    watchlist: %s\n", p)
		}
	}
}
