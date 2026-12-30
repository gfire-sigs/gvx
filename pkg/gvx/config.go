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

// Package gvx provides the embeddable Go SDK for running isolated Linux ELF64
// binaries and multi-arch OCI container images on Linux, macOS, Windows, and Android.
//
// Documentation: https://gvx.gfire.dev/
package gvx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/internal/kvspec"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/oci"
)

// PlatformType selects the guest execution backend.
type PlatformType string

const (
	// PlatformAuto selects the hardware hypervisor of the host OS (whpx on
	// Windows, hvf on macOS). On Linux it selects the kernel-trapped systrap
	// backend. On Windows it fails closed when whpx cannot start unless
	// Config.AllowUnconfinedSystrap is true.
	PlatformAuto PlatformType = "auto"
	// PlatformWHPX selects the Windows Hypervisor Platform backend.
	PlatformWHPX PlatformType = "whpx"
	// PlatformHVF selects the macOS Hypervisor.framework backend.
	PlatformHVF PlatformType = "hvf"
	// PlatformSystrap selects the native stub-subprocess backend of SPEC 3.3.
	// It runs on Windows and Linux. macOS runs on Hypervisor.framework only, so
	// New returns ErrPlatformUnavailable there.
	PlatformSystrap PlatformType = "systrap"
	// PlatformKVM selects the upstream gVisor KVM platform on Linux. It needs
	// read and write access to /dev/kvm and performs best on bare metal.
	PlatformKVM PlatformType = "kvm"
)

// NetworkMode selects the Netstack egress backend.
type NetworkMode string

// NetMode is an alias for NetworkMode.
type NetMode = NetworkMode

const (
	// NetModeNAT selects Track A: L4 Go net NAT and inbound port forwarding.
	NetModeNAT NetworkMode = "nat"
	// NetModeWireGuard selects Track B: L3 in-memory wireguard-go tunnel.
	NetModeWireGuard NetworkMode = "wg"
	// NetModeNone disables external network egress (loopback only).
	NetModeNone NetworkMode = "none"
	// NetModeLink attaches guest eth0 to a caller-supplied pre-connected
	// length-prefixed L3 IP packet stream (Config.LinkConn) with outbound host
	// networking blocked under host lockdown.
	NetModeLink NetworkMode = "link"

	// NetworkNAT is an alias for NetModeNAT.
	NetworkNAT = NetModeNAT
	// NetworkWireGuard is an alias for NetModeWireGuard.
	NetworkWireGuard = NetModeWireGuard
	// NetworkNone is an alias for NetModeNone.
	NetworkNone = NetModeNone
	// NetworkLink is an alias for NetModeLink.
	NetworkLink = NetModeLink
)

// UnixForward specifies a reverse Unix stream socket forward from a listening
// socket inside the guest VFS (GuestPath) to a host Unix domain socket
// (HostSocket) or a caller-supplied Dial callback.
type UnixForward struct {
	// GuestPath is the absolute path of the listening Unix socket inside the
	// guest VFS (for example "/run/host-services/ssh-auth.sock").
	GuestPath string

	// HostSocket is the host Unix domain socket path dialed for each guest
	// connect() when Dial is nil. Under host lockdown, Dial must be supplied by
	// a pre-lockdown helper or the runtime net.unix_forward control RPC.
	HostSocket string

	// UID and GID set the owner of the guest Unix socket inode.
	UID uint32
	GID uint32

	// Mode sets the permission bits (0..0777) of the guest Unix socket inode.
	// Zero defaults to 0o666.
	Mode uint32

	// Dial establishes one host connection per accepted guest Unix socket
	// connection. When set, HostSocket is used only as metadata.
	Dial func(ctx context.Context) (net.Conn, error)
}

const maxUnixSocketPathLen = 107

func validateUnixForwardGuestPath(guestPath string) error {
	if err := validateGuestPath(guestPath); err != nil {
		return err
	}
	if len(guestPath) > maxUnixSocketPathLen {
		return fmt.Errorf("guest Unix socket path length %d exceeds Linux sun_path limit %d", len(guestPath), maxUnixSocketPathLen)
	}
	return nil
}

// ParseUnixForward parses "GUEST_PATH=HOST_SOCKET[,uid=N][,gid=N][,mode=0600]".
func ParseUnixForward(spec string) (UnixForward, error) {
	fields, err := kvspec.Parse(spec)
	if err != nil {
		return UnixForward{}, fmt.Errorf("gvx: invalid unix forward %q: %w", spec, err)
	}
	first := fields[0]
	if !first.HasValue {
		return UnixForward{}, fmt.Errorf("gvx: invalid unix forward %q (want GUEST_PATH=HOST_SOCKET[,uid=N][,gid=N][,mode=0600])", spec)
	}
	guestPath := first.Key
	if err := validateUnixForwardGuestPath(guestPath); err != nil {
		return UnixForward{}, fmt.Errorf("gvx: invalid unix forward guest path %q: %w", guestPath, err)
	}
	hostSock := first.Value
	if strings.TrimSpace(hostSock) == "" {
		return UnixForward{}, fmt.Errorf("gvx: invalid unix forward %q: empty host socket path", spec)
	}
	if rest, hasTilde := strings.CutPrefix(hostSock, "~/"); hasTilde {
		home, err := os.UserHomeDir()
		if err != nil {
			return UnixForward{}, fmt.Errorf("gvx: resolve ~ in host socket %q: %w", hostSock, err)
		}
		hostSock = filepath.Join(home, rest)
	}
	uf := UnixForward{
		GuestPath:  guestPath,
		HostSocket: hostSock,
	}
	for _, field := range fields[1:] {
		if !field.HasValue {
			return UnixForward{}, fmt.Errorf("gvx: invalid unix forward option %q in %q (want key=value)", field.Key, spec)
		}
		k := strings.ToLower(field.Key)
		v := strings.TrimSpace(field.Value)
		switch k {
		case "uid":
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return UnixForward{}, fmt.Errorf("gvx: invalid unix forward uid %q: %w", v, err)
			}
			uf.UID = uint32(n)
		case "gid":
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return UnixForward{}, fmt.Errorf("gvx: invalid unix forward gid %q: %w", v, err)
			}
			uf.GID = uint32(n)
		case "mode":
			n, err := strconv.ParseUint(v, 8, 32)
			if err != nil || n == 0 || n > 0o777 {
				return UnixForward{}, fmt.Errorf("gvx: invalid unix forward mode %q (want octal 0001..0777)", v)
			}
			uf.Mode = uint32(n)
		default:
			return UnixForward{}, fmt.Errorf("gvx: unknown unix forward option %q (want uid, gid, or mode)", k)
		}
	}
	return uf, nil
}

// PortForward specifies an inbound host-to-guest port forward (-p host:guest).
type PortForward struct {
	HostPort    uint16
	GuestPort   uint16
	Protocol    string
	BindAddress string

	// HostSocket is the path of a host Unix socket that forwards each
	// connection to GuestPort over TCP or to GuestSocket inside the guest VFS.
	// When it is set, HostPort and BindAddress are unused. New removes a socket
	// file that an earlier run left at the path.
	HostSocket string

	// GuestSocket is the absolute path of a Unix stream socket listening inside
	// the guest VFS. When it is set, GuestPort is unused and Protocol must be
	// empty or "unix".
	GuestSocket string
}

// ParsePortForward parses a publish specification that names one forward.
// ParsePortForwards describes the forms.
func ParsePortForward(spec string) (PortForward, error) {
	forwards, err := ParsePortForwards(spec)
	if err != nil {
		return PortForward{}, err
	}
	if len(forwards) != 1 {
		return PortForward{}, fmt.Errorf("gvx: publish specification %q names %d ports, want one", spec, len(forwards))
	}
	return forwards[0], nil
}

// ParsePortForwards parses a Docker publish specification: "guest",
// "host:guest", "ip:host:guest", or "ip::guest", with an optional "/tcp" or
// "/udp" suffix. A host port of zero, and a specification with only a guest
// port, ask for a free host port. The default bind address is 127.0.0.1. An
// IPv6 address is written in brackets. A port range, such as
// "8000-8009:8000-8009" or "8000-8009", names one forward for each port; two
// ranges must have the same length. "unix:PATH:GUEST" forwards a host Unix
// socket to a guest TCP port. "unix:HOST_PATH:unix:GUEST_PATH" and
// "[IP:]HOST_PORT:unix:GUEST_PATH" forward host connections to a Unix stream
// socket inside the guest VFS.
func ParsePortForwards(spec string) ([]PortForward, error) {
	return ParsePortForwardsWith(spec, tuning.Values{})
}

// ParsePortForwardsWith is ParsePortForwards with the tunables of a Config. The
// tunable net.forward.max_port_range sets the longest range.
func ParsePortForwardsWith(spec string, t tuning.Values) ([]PortForward, error) {
	rules, err := netbackend.ParsePortForwardSpecs(spec, true, true, t)
	if err != nil {
		return nil, fmt.Errorf("gvx: %w", err)
	}
	out := make([]PortForward, 0, len(rules))
	for _, rule := range rules {
		pf := PortForward{
			GuestPort:   rule.GuestPort,
			Protocol:    rule.Proto,
			HostSocket:  rule.HostSocket,
			GuestSocket: rule.GuestSocket,
		}
		if rule.HostSocket == "" {
			pf.HostPort, pf.BindAddress = rule.HostPort, rule.HostIP
		}
		out = append(out, pf)
	}
	return out, nil
}

// Resources limits what the guest may use. A zero field means no limit.
type Resources struct {
	// MemoryBytes is the largest memory use of the guest. A value above zero
	// must be at least MinMemoryLimit. The sandbox kills a guest that passes it.
	MemoryBytes int64

	// CPUMillis is the CPU quota in thousandths of a CPU. The guest sees that
	// many CPUs rounded up and the Sentry enforces a tamper-proof CFS bandwidth
	// cap per sandbox. Windows also caps the host process job CPU rate.
	CPUMillis int64

	// PidsLimit caps the total number of guest tasks (threads/processes) inside
	// the sandbox via the root cgroup2 pids controller. Zero means unlimited.
	PidsLimit int64
}

// IOUringConfig enables the in-Sentry io_uring engine for one sandbox.
type IOUringConfig struct {
	// Enabled exposes io_uring_setup, io_uring_enter, and io_uring_register.
	// When false, the three syscalls return ENOSYS.
	Enabled bool

	// Limits bounds engine resources. A zero field selects its default; a
	// negative field fails New with ErrInvalidConfig.
	Limits IOUringLimits
}

// IOUringLimits bounds io_uring resources of one sandbox.
type IOUringLimits struct {
	MaxRings                 int
	MaxInflight              int
	MaxWorkers               int
	MaxSQPollRings           int
	MaxRegisteredBufferBytes int64
}

// ErrInvalidConfig marks a Config that New rejects before it opens any host
// handle. Callers separate usage errors from runtime failures with errors.Is.
var ErrInvalidConfig = errors.New("gvx: invalid configuration")

// Re-exported extra packet-link bounds and name validation so pkg/rungvx
// validates --link-nic without importing pkg/netbackend.
const (
	MaxExtraLinks    = netbackend.MaxExtraLinks
	PacketLinkMinMTU = netbackend.PacketLinkMinMTU
	PacketLinkMaxMTU = netbackend.PacketLinkMaxMTU
)

// ValidateExtraLinkName validates a guest interface name for an extra packet
// link NIC.
func ValidateExtraLinkName(name string) error {
	return netbackend.ValidateExtraLinkName(name)
}

// LinkNIC describes an extra L3 packet-link NIC attached alongside NAT eth0.
type LinkNIC struct {
	// Name is the guest interface name (1..15 bytes, excluding lo and eth0).
	Name string
	// Conn is the pre-connected stream carrying 4-byte big-endian
	// length-prefixed L3 IP packets. New and Restore take ownership of Conn.
	Conn net.Conn
	// MTU sets the initial L3 MTU (68..65535). Zero selects
	// netbackend.DefaultPacketLinkMTU (1500).
	MTU uint32
}

// Config configures a gvx Sandbox instance.
type Config struct {
	// Platform selects the execution backend ("auto", "whpx", "hvf", "kvm", or "systrap").
	Platform PlatformType

	// AllowUnconfinedSystrap permits PlatformAuto on Windows to fall back to
	// PlatformSystrap when whpx is unavailable. Windows offers no kernel
	// syscall trap for stub processes, so untrusted workloads require whpx.
	AllowUnconfinedSystrap bool

	// NetworkMode selects the network backend ("nat", "wg", "none", or "link").
	NetworkMode NetworkMode

	// LinkConn is the pre-connected stream carrying 4-byte big-endian
	// length-prefixed L3 IP packets when NetworkMode is NetModeLink. New and
	// Restore take ownership of LinkConn and close it on error or Sandbox.Close.
	LinkConn net.Conn

	// LinkMTU sets the initial L3 MTU of eth0 in NetModeLink (68..65535). Zero
	// selects netbackend.DefaultPacketLinkMTU (1500).
	LinkMTU uint32

	// ExtraLinks attaches one or more extra framed L3 packet-link NICs
	// alongside NAT eth0 when NetworkMode is NetModeNAT. Each NIC comes up with
	// no addresses or routes; the default route and NAT egress policy stay on
	// eth0. New and Restore take ownership of every Conn and close it on error
	// or Sandbox.Close. Checkpoints do not record sockets; pass fresh
	// connections on Restore.
	ExtraLinks []LinkNIC

	// NetworkBandwidth limits guest transmit and receive in NAT mode. A zero
	// rate leaves that direction unlimited.
	NetworkBandwidth netbackend.BandwidthRates

	// NetworkPolicy supplies the initial host policy for NAT. A nil policy
	// leaves the firewall off until a control client installs a policy.
	NetworkPolicy *netbackend.NATPolicyConfig

	compiledNATPolicy *netbackend.CompiledNATPolicy

	// IsolateLAN blocks outbound NAT connections to RFC1918, loopback, and
	// link-local LAN addresses when NetworkMode is NetModeNAT. IsolateLANAllow
	// exempts listed private prefixes.
	IsolateLAN bool

	// IsolateLANAllow lists the private prefixes that IsolateLAN leaves
	// reachable, such as the network of a NAS. It requires NetModeNAT and
	// IsolateLAN. netbackend.ValidateIsolateLANAllow states the rules for a
	// prefix, and a list that breaks them makes New and Restore fail with
	// ErrInvalidConfig. A checkpoint does not record the list, so Restore takes
	// it from its own Config.
	//
	// The list lifts only the IsolateLAN refusal of private addresses. The
	// host gateway and the loopback, link-local, and multicast addresses stay
	// refused. A listed address still passes through NetworkPolicy,
	// TCPEgressFilter, UDPEgressFilter, and StreamInterceptor. A prefix grants
	// every address in it, so list the narrowest range that the guest needs. A
	// control update that turns IsolateLAN off suspends the list until an
	// update turns IsolateLAN on again.
	IsolateLANAllow []netip.Prefix

	// HostDNSServers lists the DNS servers of the host, each a bare IP or
	// "ip:port". A bare IP uses port 53. When set, they replace the discovery
	// of the host resolver configuration for two users: the DNS relay of the
	// guest network (NAT and WireGuard modes) and the registry requests of an
	// image pull. A host without a resolver configuration, such as an Android
	// app, needs them: the embedder reads the servers from the system. When
	// empty, the discovery of the host stays in force. A WireGuard config
	// that names its own DNS servers keeps them for the guest relay.
	HostDNSServers []string

	// DNSStubAddrs lists extra in-guest IPv4 UDP and TCP endpoints (such as
	// 127.0.0.11:53) that the virtual DNS relay answers in NAT mode.
	// Configured endpoints bypass IsolateLAN and egress filters and take
	// precedence over matching guest loopback binds. Checkpoints do not record
	// this list; pass it again on Restore.
	DNSStubAddrs []netip.AddrPort

	// NetRaw lets the guest open raw IP sockets and use iptables, as the runsc
	// flag --net-raw does. dockerd and its bridge network need it. A raw
	// socket can send packets with any source address on the guest network,
	// so the SDK default is off. The rungvx CLI turns it on through its
	// --privileged flag, which is on by default.
	NetRaw bool

	// AllowPacketSocketWrite lets the guest send packets on AF_PACKET sockets.
	// It needs NetRaw. The SDK default allows only reads, as in runsc. The
	// rungvx CLI turns it on through --privileged.
	AllowPacketSocketWrite bool

	// NFTables serves nftables beside the legacy iptables. It needs NetRaw.
	// A program that finds nftables may prefer it, so keep it off for images
	// that select their iptables variant by probing. The sandbox refuses
	// checkpoint and restore, because the rules are not saved.
	NFTables bool

	// ProtectInit gives the first process of every PID namespace the
	// protection that Linux gives it: a signal from its own namespace that
	// it does not catch has no effect, SIGKILL and SIGSTOP included. The host
	// and parent namespaces still end it. runsc inside the guest needs this.
	ProtectInit bool

	// PortForwards lists inbound host-to-guest port forwardings (-p host:guest).
	PortForwards []PortForward

	// UnixForwards lists reverse guest-to-host Unix stream socket forwardings
	// (--unix-forward GUEST_PATH=HOST_SOCKET[,uid=...,gid=...,mode=...]).
	UnixForwards []UnixForward

	// WireGuardConfigPath is the path to a WireGuard INI configuration file
	// when NetworkMode is NetModeWireGuard.
	WireGuardConfigPath string

	// WireGuardConfig provides an in-memory WireGuard configuration when
	// NetworkMode is NetModeWireGuard.
	WireGuardConfig *netbackend.WireGuardConfig

	// StreamInterceptor is an optional host-side L4/L7 proxy hook for outbound
	// NAT streams.
	StreamInterceptor netbackend.StreamInterceptor

	// TCPEgressFilter optionally admits or drops each outbound NAT TCP
	// connection by its host destination before the forwarder dials it or calls
	// StreamInterceptor. A denied connection receives no host dial and no TCP
	// reset unless TCPEgressReset is set. Queries to the virtual DNS relay at
	// 10.0.2.3:53 bypass it. It requires NetModeNAT. A checkpoint does not
	// record the filter, so set it again in the Config passed to Restore.
	TCPEgressFilter netbackend.TCPEgressFilter

	// TCPEgressReset makes a connection that TCPEgressFilter denies fail at
	// once with ECONNREFUSED in the guest, as a refusal by IsolateLAN does. By
	// default the forwarder drops the SYN, and the guest waits for its own
	// timeout, 127 s for connect(2) on Linux. It requires TCPEgressFilter. A
	// checkpoint does not record it, so set it again in the Config passed to
	// Restore.
	TCPEgressReset bool

	// UDPEgressFilter optionally admits or drops each outbound NAT UDP flow
	// by its host destination. StreamInterceptor sees only TCP streams, so an
	// embedder that owns egress through it decides UDP here. It requires
	// NetModeNAT. A checkpoint does not record the filter, so set it again in
	// the Config passed to Restore.
	UDPEgressFilter netbackend.UDPEgressFilter

	// UDPEgressFlowFilter is a UDPEgressFilter that also learns the source
	// address of the flow, by which an embedder can find the sending program. If
	// both are set, a flow needs the consent of both. It requires NetModeNAT. A
	// checkpoint does not record it, so set it again in the Config passed to
	// Restore.
	UDPEgressFlowFilter netbackend.UDPEgressFlowFilter

	// LookupHost optionally resolves or filters hostnames for the virtual NAT
	// DNS relay at 10.0.2.3:53. Returning netbackend.ErrDNSRefused answers
	// REFUSED (including for non-A/AAAA queries) without forwarding upstream;
	// returning a *net.DNSError with IsNotFound answers NXDOMAIN without
	// forwarding upstream; a timeout or cancellation answers SERVFAIL without
	// forwarding upstream. Any other error falls back to upstream host DNS
	// servers, so policy hooks that must fail closed should return
	// netbackend.ErrDNSRefused. It requires NetModeNAT and cannot combine with
	// NetworkBandwidth or NetworkPolicy. A checkpoint does not record the hook,
	// so set it again in the Config passed to Restore.
	LookupHost func(ctx context.Context, host string) ([]netip.Addr, error)

	// OCIImage specifies an OCI image reference, OCI archive tar path, or
	// built-in image name (e.g. "alpine:3.20", "nginx:alpine", "python:3.12-alpine").
	OCIImage string

	// OCILayerTars provides raw in-memory .tar or .tar.gz layer streams to
	// compile into cached <sha256>.erofs layers and mount in lower-to-upper order.
	OCILayerTars [][]byte

	// OCICacheDir overrides the default host EROFS layer cache directory. When
	// set and VolumeDir is empty, named volumes also live in
	// <OCICacheDir>/volumes.
	OCICacheDir string

	// LayerCache supplies a caller-owned oci.LayerCache reused across Sandbox
	// creations and Restores in one process. Callers retain ownership; Sandbox
	// never closes or mutates LayerCache. Cannot be combined with OCICacheDir,
	// OCIKeepBlobs, or explicit oci.* tunables in Tuning. HostDNSServers
	// configures only the guest DNS relay and does not mutate LayerCache; pass
	// oci.CacheOptions.DNSServers or call SetDNSServers on the cache instead.
	// VolumeDir does not inherit LayerCache.Dir() because a shared layer cache
	// may be read-only.
	LayerCache *oci.LayerCache

	// VolumeDir overrides the host directory storing named volumes (and
	// private ephemeral scratch images under <VolumeDir>/.ephemeral-volumes).
	// It takes precedence over OCICacheDir and VolumeDirEnv (GVX_VOLUME_DIR).
	VolumeDir string

	// OCIKeepBlobs retains original image blobs in the layer cache when pulling
	// or loading OCIImage, so SaveImages works offline and PushImage needs no
	// source registry.
	OCIKeepBlobs bool

	// RegistryBaseURL specifies an optional HTTP/HTTPS OCI registry base URL.
	RegistryBaseURL string

	// PullPolicy selects when OCIImage comes from its registry: PullAlways,
	// PullMissing, or PullNever. Empty means PullMissing. An archive path in
	// OCIImage ignores it.
	PullPolicy PullPolicy

	// Warnings receives host-side warning lines, such as the use of a cached
	// image after a registry denies access. A nil value discards them.
	Warnings io.Writer

	// DebugLog receives Sentry kernel log lines while the sandbox is open. A
	// nil value leaves Sentry logging to the GVX_DEBUG_LOG environment variable.
	DebugLog io.Writer

	// BinaryPath specifies a host path to a Linux ELF64 binary to execute.
	BinaryPath string

	// ELFBytes provides an in-memory Linux ELF64 binary to execute directly.
	ELFBytes []byte

	// WorkspacePath specifies the host directory to mount at /workspace via
	// fsimpl/hostfs (os.OpenRoot + .gvx_meta).
	WorkspacePath string

	// WorkspaceReadOnly mounts /workspace in read-only mode.
	WorkspaceReadOnly bool

	// WorkspaceMetaDir overrides the host directory storing .gvx_meta and
	// .gvx_meta.lock for WorkspacePath. Valid only when WorkspacePath is set.
	// The directory must already exist and cannot overlap any mounted host path.
	WorkspaceMetaDir string

	// WorkspaceSymlinkMode selects how hostfs stores guest-created symbolic
	// links and exposes host symbolic links inside WorkspacePath. Valid only
	// when WorkspacePath is set. Empty defaults to SymlinkVirtual (or
	// SymlinkContained when WorkspacePermMode is HostPermHost). SymlinkHost is
	// Linux only; with HostPermHost it writes guest links verbatim to the host.
	WorkspaceSymlinkMode SymlinkMode

	// WorkspacePermMode selects how hostfs persists permissions and ownership
	// inside WorkspacePath. Valid only when WorkspacePath is set. Empty
	// defaults to HostPermVirtual. HostPermHost is unsupported on Windows and
	// cannot be combined with WorkspaceMetaDir or SymlinkVirtual.
	WorkspacePermMode HostPermMode

	// Mounts lists extra guest mounts: bind mounts of host directories, named
	// volumes, and tmpfs mounts. WorkspacePath and WorkspaceReadOnly stay the
	// shorthand for the bind mount at /workspace, so no entry of Mounts may use
	// /workspace when WorkspacePath is set.
	Mounts []Mount

	// ServeMounts lists rpcfs mounts to reattach during Restore. Each entry
	// must match a MountRPCFS entry in the checkpoint manifest. Entries in the
	// manifest omitted from ServeMounts restore in detached mode and return EIO
	// until a client reconnects via mount.serve.
	ServeMounts []ServeMount

	// ReadOnlyRoot mounts the root file system of the guest in read-only mode
	// after the guest setup. /proc, /sys, /dev, /dev/shm, /dev/pts, and every
	// mount of WorkspacePath and Mounts keep their own access flags.
	ReadOnlyRoot bool

	// RootVolume names a persistent ext4lite volume or a host .ext4 image
	// path for the writable upper layer of the container root filesystem. A
	// value without a path separator names <name>.ext4 in the volume directory;
	// a value with a path separator names an image file at that host path. When
	// empty, writes to the root filesystem stay in memory and end at exit.
	// RootVolume requires OCI image layers and cannot be combined with
	// ReadOnlyRoot.
	RootVolume string

	// Argv is the command vector passed to the guest process.
	Argv []string

	// Entrypoint replaces the image Entrypoint when EntrypointSet is true. An
	// empty Entrypoint with EntrypointSet clears the image Entrypoint. Docker
	// rules apply: Argv, when it is not empty, wins over Entrypoint and Cmd.
	Entrypoint    []string
	EntrypointSet bool

	// Cmd replaces the image Cmd. The guest runs the Entrypoint followed by Cmd.
	// An override of the Entrypoint drops the image Cmd.
	Cmd []string

	// Envv is the environment variable list ("KEY=VALUE") that the sandbox
	// merges over the image Env. A key in Envv replaces the same key of the image.
	Envv []string

	// User is a Docker user specification: "name", "uid", "user:group", or
	// "uid:gid". The sandbox resolves names in the /etc/passwd and /etc/group
	// of the guest. The empty string means the image User, and then root.
	User string

	// Umask sets the initial file mode creation mask (0..0777) for the initial
	// guest process and control-socket exec processes. A nil pointer defaults
	// to 0022.
	Umask *uint32

	// HostIdentity runs the guest as the effective user, effective group, and
	// supplementary groups of the host process. It excludes User and overrides
	// the image User. Use it with mounts that set perms=host so Sentry checks
	// and host kernel checks agree. Supported on Unix hosts (Linux, macOS,
	// Android); macOS XNU caps supplementary groups from getgroups(2) at 16.
	// Unsupported on Windows.
	HostIdentity bool

	// Hostname is the hostname of the guest. The default is "gvx".
	Hostname string

	// HostCACerts makes the guest trust the root certificates that the host
	// trusts. It is for a host behind a proxy that inspects TLS, and for a host
	// that uses a private registry. New reads the roots before the host
	// lockdown: from the SSL_CERT_FILE and SSL_CERT_DIR variables or the system
	// bundle on Linux, from the keychains and the trust settings on macOS, and
	// from the ROOT store on Windows. On macOS and Windows, SSL_CERT_FILE and
	// SSL_CERT_DIR add roots. New fails when the host has no root.
	//
	// At the start of the guest, the sandbox adds the roots that an image
	// bundle lacks to each bundle that exists (/etc/ssl/certs/ca-certificates.crt,
	// /etc/ssl/cert.pem, and the RHEL and SUSE paths), and it writes them as
	// anchor files for update-ca-certificates and update-ca-trust. The writes go
	// to the layer of the guest, so the image stays unchanged. A path below a
	// mount stays as the mount shows it. Only the processes of the guest trust
	// the roots: a container that dockerd starts in the guest does not. The
	// default is false.
	HostCACerts bool

	// AllowSUID makes the guest obey the set-user-ID and set-group-ID bits of
	// executables, as the runsc flag --allow-suid does. sudo, su, and passwd
	// need it when the guest user is not root. The SDK default ignores the
	// bits. The rungvx CLI turns it on through --privileged.
	AllowSUID bool

	// Name is an optional container name that follows the Docker rule
	// [a-zA-Z0-9][a-zA-Z0-9_.-]+. The sandbox uses it as the container ID of the
	// kernel. A run has no other state, so the name has no further effect.
	Name string

	// Resources limits the memory and the CPU of the guest.
	Resources Resources

	// Tuning sets the host-side limits and time values that Linux has no knob
	// for, such as the MTU of eth0 at the start (net.nat.mtu) and the number of
	// NAT UDP sessions (net.nat.udp_sessions). The zero value selects the
	// defaults. Build a value with tuning.Parse, tuning.ParseJSON, or the Set
	// and With methods of tuning.Values. The package tuning lists every key.
	Tuning tuning.Values

	// PublishAll publishes every port that the image declares with EXPOSE to a
	// free port of 127.0.0.1. It needs the nat network mode and an image.
	PublishAll bool

	// AutoPublishPorts publishes guest TCP listeners and iptables NAT DNAT
	// ports on host 127.0.0.1 (or AutoPublishAddr) automatically while the
	// sandbox runs. Static rules in PortForwards keep precedence. It needs the
	// nat network mode.
	AutoPublishPorts bool

	// AutoPublishAddr overrides the host bind IP address used by
	// AutoPublishPorts (defaults to "127.0.0.1"). Setting a non-loopback IP
	// authorizes that address under host lockdown for automatic publishing.
	// Requires AutoPublishPorts and the nat network mode.
	AutoPublishAddr string

	// DynamicPorts enables runtime loopback port publishing (`port add`) under
	// host lockdown without automatic guest port polling. It needs nat mode.
	DynamicPorts bool

	// DynamicPortAddrs lists explicit host IP literals (such as "0.0.0.0" or a
	// LAN IP) that runtime `port add` may bind under host lockdown. Unlisted
	// addresses and Unix domain sockets remain denied. It needs nat mode.
	DynamicPortAddrs []string

	// AllowVolumeAttach enables POSIX Unix SCM_RIGHTS ext4lite volume attachment
	// over the control socket under Linux seccomp lockdown.
	AllowVolumeAttach bool

	// AllowBindAttach enables POSIX Unix SCM_RIGHTS hostfs bind-mount attachment
	// (`mount add --type bind`) over the control socket under host lockdown. On
	// macOS Seatbelt this permits consuming per-path sandbox file extensions
	// issued by the unlocked client while keeping all other paths denied. On
	// Linux, it skips Landlock for boot-time and runtime bind mounts (disabling
	// kernel-enforced host path confinement) while keeping seccomp active.
	// In-process hostfs then confines binds using openat2 or openat.
	AllowBindAttach bool

	// AndroidDevices registers the Android devices for Android guests: the binder
	// file system (binderfs), /dev/ashmem, /dev/hw_random, /dev/dma_heap/system,
	// the loop control (/dev/loop-control), and the loop devices (/dev/loop0 to
	// /dev/loop7). It also makes the ext4 file system type mount the images of loop
	// devices. An ext4 mount of a block source needs a loop device. Without this
	// option, the ext4 type serves only the volume mounts of the sandbox. The loop
	// devices send their kernel events to uevent sockets. The guest also gets the
	// Android files of /proc: /proc/pressure, /proc/vmstat, /proc/zoneinfo, and
	// settings under /proc/sys that store a value with no other effect. The guest
	// kernel also accepts the bpf(2) commands but runs no program that bpf(2)
	// loads. It reports the release 5.4.289-gvisor and stores real-time scheduler
	// policies without effect. It clears two lock bits of PR_SET_SECUREBITS, so the
	// kernel does not enforce them. Without a terminal, the guest gets no
	// /dev/console, because Android init would start its console shell again
	// every 5 s. A sandbox with this option refuses checkpoint and restore. The
	// option is off by default, because it adds kernel surface that a normal
	// guest does not need. While this option is set, the built-in Android
	// extension reserves the name "android", so Config.Extensions cannot hold an
	// extension with it.
	AndroidDevices bool

	// WorkDir is the initial guest working directory (defaults to "/workspace"
	// when WorkspacePath is set, or "/").
	WorkDir string

	// Stdin is the guest standard input reader.
	Stdin io.Reader

	// Stdout is the guest standard output writer.
	Stdout io.Writer

	// Stderr is the guest standard error writer.
	Stderr io.Writer

	// TTY allocates a pseudo-terminal line discipline for guest stdio (FD 0, 1, 2).
	TTY bool

	// Architecture is the Linux guest architecture ("amd64" or "arm64").
	// It selects the OCI manifest and the required ELF machine type. It
	// defaults to runtime.GOARCH. The hardware backends run only the host
	// architecture.
	Architecture string

	// CPUProfile selects the CPU features that the Sentry reports to the
	// guest. Empty means CPUProfileHost. Every other profile reports one
	// fixed baseline in /proc/cpuinfo, AT_HWCAP, AT_HWCAP2, the XSAVE signal
	// frames, and each CPUID instruction that the backend traps. A checkpoint
	// of such a guest restores on every host that has the baseline. New fails
	// with ErrInvalidConfig when the profile has no definition on the host
	// architecture or the host lacks one of its features.
	//
	// The profile does not disable an instruction. A guest that reads the
	// processor without a trap, or that executes an instruction outside the
	// baseline, still reaches the host processor. Restore keeps the features
	// that the bundle saved and rejects a profile other than CPUProfileHost.
	CPUProfile CPUProfile

	// CheckpointDir is an optional host directory where New or Restore
	// pre-opens the checkpoint bundle files (manifest.json, state.img,
	// pages.meta, and pages.img) before the host lockdown.
	CheckpointDir string

	// CheckpointListener is an optional pre-bound listener for external
	// checkpoint control requests. Retained for backward compatibility; prefer
	// ControlListener for full gvx-ctrl/2 runtime control.
	CheckpointListener net.Listener

	// ControlListener is an optional pre-bound listener for gvx-ctrl/2 control
	// socket RPCs (and legacy v1 JSON checkpoint requests). New and Restore take
	// ownership of this listener and close it on failure or Sandbox.Close.
	ControlListener net.Listener

	// ControlToken is an optional secret required in v2 HELLO and legacy v1
	// checkpoint requests. Required on TCP and Windows listeners.
	ControlToken string

	// ControlPolicy selects the baseline capability set ("default", "readonly",
	// or "checkpoint-only"). Empty defaults to control.PolicyDefault.
	ControlPolicy control.Policy

	// ControlDisable disables specific capability names or groups (such as
	// "exec", "fs.import", "mount", "net.dial").
	ControlDisable []string

	// DisableHostLockdown skips pkg/hostlockdown. New applies the lockdown
	// (Windows RestrictedToken and JobObject, or macOS Seatbelt) by default,
	// after it opens all host handles. The lockdown is irreversible for
	// the host process, so embedders that keep using the process for other
	// work must set this field.
	DisableHostLockdown bool

	// DeviceLandlockV4 accepts extension host devices under a lockdown whose
	// Landlock ABI is v4, which lacks IOCTL_DEV. Landlock still limits opens
	// to the granted device paths and host mounts, and seccomp still limits
	// ioctl commands to the extension's set. What v4 gives up: those commands
	// can also reach device nodes that already exist inside a mounted host
	// directory. New writes a warning to Warnings when it relies on this. ABI
	// v5 or later needs no setting.
	DeviceLandlockV4 bool

	// Extensions lists optional host-backed sandbox extensions bound to this
	// Sandbox instance before host lockdown. Core defines no global registry;
	// every caller supplies extensions explicitly per sandbox. The name "android"
	// is reserved while AndroidDevices is set, because the built-in Android
	// extension uses it.
	Extensions []Extension

	// IOUring configures the opt-in in-Sentry io_uring engine for this sandbox.
	IOUring IOUringConfig
}

// defaultHostname is the guest hostname when Config.Hostname is empty.
const defaultHostname = "gvx"

var (
	containerNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]+$`)
	// hostnamePattern accepts what Linux sethostname takes: at most 64 bytes.
	hostnamePattern = regexp.MustCompile(`^[a-zA-Z0-9.-]{1,64}$`)
)

// ParseHostDNSServers validates the entries of Config.HostDNSServers: a bare
// IP, which uses port 53, or "ip:port". It skips empty entries. A bad entry
// wraps ErrInvalidConfig. A caller that pulls images with its own layer cache
// passes the result to oci.LayerCache.SetDNSServers.
func ParseHostDNSServers(raw []string) ([]netip.AddrPort, error) {
	servers, err := netbackend.ParseDNSServers(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: host DNS servers: %w", ErrInvalidConfig, err)
	}
	return servers, nil
}

// ParseDNSStubAddrs validates raw stub DNS addresses for Config.DNSStubAddrs.
// Each entry is a bare IPv4 address (defaulting to port 53) or "ipv4:port". It
// skips empty entries and wraps invalid entries with ErrInvalidConfig.
func ParseDNSStubAddrs(raw []string) ([]netip.AddrPort, error) {
	addrs, err := netbackend.ParseDNSStubAddrs(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: DNS stub addresses: %w", ErrInvalidConfig, err)
	}
	return addrs, nil
}

// normalize applies defaults and rejects contradictory settings before New
// opens any host handle. Every rejection wraps ErrInvalidConfig.
func (c *Config) validateExtraLinks() error {
	if len(c.ExtraLinks) == 0 {
		return nil
	}
	if c.NetworkMode != NetModeNAT {
		return fmt.Errorf("%w: ExtraLinks requires network mode %q", ErrInvalidConfig, NetModeNAT)
	}
	if len(c.ExtraLinks) > netbackend.MaxExtraLinks {
		return fmt.Errorf("%w: ExtraLinks count %d exceeds limit %d", ErrInvalidConfig, len(c.ExtraLinks), netbackend.MaxExtraLinks)
	}
	seenNames := make(map[string]struct{}, len(c.ExtraLinks))
	seenConns := make(map[any]struct{}, len(c.ExtraLinks))
	for _, ln := range c.ExtraLinks {
		if err := validateOneExtraLink(ln, seenNames, seenConns); err != nil {
			return err
		}
	}
	return nil
}

func isConnComparable(c net.Conn) bool {
	if c == nil {
		return true
	}
	return isValueComparable(reflect.ValueOf(c))
}

func isValueComparable(v reflect.Value) bool {
	if !v.IsValid() {
		return true
	}
	switch v.Kind() {
	case reflect.Slice, reflect.Map, reflect.Func:
		return false
	case reflect.Interface:
		if v.IsNil() {
			return true
		}
		return isValueComparable(v.Elem())
	case reflect.Struct:
		for _, field := range v.Fields() {
			if !isValueComparable(field) {
				return false
			}
		}
		return true
	case reflect.Array:
		for i := range v.Len() {
			if !isValueComparable(v.Index(i)) {
				return false
			}
		}
		return true
	default:
		return v.Type().Comparable()
	}
}

func validateOneExtraLink(ln LinkNIC, seenNames map[string]struct{}, seenConns map[any]struct{}) error {
	if err := netbackend.ValidateExtraLinkName(ln.Name); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	if _, dup := seenNames[ln.Name]; dup {
		return fmt.Errorf("%w: duplicate extra link name %q", ErrInvalidConfig, ln.Name)
	}
	seenNames[ln.Name] = struct{}{}
	if err := netbackend.ValidatePacketLinkConn(ln.Conn); err != nil {
		return fmt.Errorf("%w: extra link %q: %w", ErrInvalidConfig, ln.Name, err)
	}
	if !isConnComparable(ln.Conn) {
		return fmt.Errorf("%w: extra link %q uses a non-comparable net.Conn", ErrInvalidConfig, ln.Name)
	}
	if _, dup := seenConns[ln.Conn]; dup {
		return fmt.Errorf("%w: extra link %q reuses a net.Conn", ErrInvalidConfig, ln.Name)
	}
	seenConns[ln.Conn] = struct{}{}
	if ln.MTU != 0 && (ln.MTU < netbackend.PacketLinkMinMTU || ln.MTU > netbackend.PacketLinkMaxMTU) {
		return fmt.Errorf("%w: extra link %q MTU %d out of range [%d, %d]", ErrInvalidConfig, ln.Name, ln.MTU, netbackend.PacketLinkMinMTU, netbackend.PacketLinkMaxMTU)
	}
	return nil
}

func (c *Config) normalize() error {
	return c.normalizeWithMode(false)
}

func (c *Config) normalizeWithMode(hasManifestLayers bool) error {
	if c.Platform == "" {
		c.Platform = PlatformAuto
	}
	policy, err := ParsePullPolicy(string(c.PullPolicy))
	if err != nil {
		return err
	}
	c.PullPolicy = policy
	hostDNS, err := ParseHostDNSServers(c.HostDNSServers)
	if err != nil {
		return err
	}
	c.HostDNSServers = nil
	for _, ap := range hostDNS {
		c.HostDNSServers = append(c.HostDNSServers, ap.String())
	}
	hasDNSStubs := len(c.DNSStubAddrs) > 0
	dnsStubs, err := netbackend.ValidateDNSStubAddrs(c.DNSStubAddrs)
	if err != nil {
		return fmt.Errorf("%w: DNS stub addresses: %w", ErrInvalidConfig, err)
	}
	c.DNSStubAddrs = dnsStubs
	if c.LayerCache != nil {
		if strings.TrimSpace(c.LayerCache.Dir()) == "" {
			return fmt.Errorf("%w: LayerCache must be constructed via NewLayerCache, NewLayerCacheWithOptions, or oci.NewLayerCacheWithOptions", ErrInvalidConfig)
		}
		bs := c.LayerCache.BlockSize()
		if bs <= 0 || bs%int(hostarch.PageSize) != 0 {
			return fmt.Errorf("%w: LayerCache block size %d must be a positive multiple of Sentry page size %d", ErrInvalidConfig, bs, hostarch.PageSize)
		}
		if c.OCICacheDir != "" {
			return fmt.Errorf("%w: LayerCache cannot be combined with OCICacheDir", ErrInvalidConfig)
		}
		if c.OCIKeepBlobs {
			return fmt.Errorf("%w: LayerCache cannot be combined with OCIKeepBlobs; set oci.CacheOptions.KeepBlobs on the cache instead", ErrInvalidConfig)
		}
		if c.Tuning.HasPrefix("oci.") {
			return fmt.Errorf("%w: LayerCache cannot be combined with oci.* tunables in Tuning; pass tuning values to NewLayerCacheWithOptions instead", ErrInvalidConfig)
		}
	}
	switch c.Platform {
	case PlatformAuto, PlatformWHPX, PlatformHVF, PlatformSystrap, PlatformKVM:
	default:
		return fmt.Errorf("%w: unsupported platform %q", ErrInvalidConfig, c.Platform)
	}

	if c.Architecture == "" {
		c.Architecture = runtime.GOARCH
	}
	if _, err := elfMachine(c.Architecture); err != nil {
		return err
	}
	if c.Architecture != runtime.GOARCH {
		if runtime.GOOS == "linux" || runtime.GOOS == "android" {
			return fmt.Errorf("%w: guest architecture %s cannot run on a %s Linux host: the upstream kvm and systrap platforms run only the host architecture", ErrInvalidConfig, c.Architecture, runtime.GOARCH)
		}
		if c.Platform != PlatformSystrap {
			return fmt.Errorf("%w: guest architecture %s needs -platform=systrap on a %s host: the hardware backends run only the host architecture", ErrInvalidConfig, c.Architecture, runtime.GOARCH)
		}
	}

	// The check uses the features of the host processor. New repeats it with
	// the features of the backend, which can be fewer.
	profile, err := ParseCPUProfile(string(c.CPUProfile))
	if err != nil {
		return err
	}
	c.CPUProfile = profile
	if _, err := restrictToCPUProfile(cpuid.HostFeatureSet(), profile); err != nil {
		return err
	}

	if c.NetworkMode == "" {
		c.NetworkMode = NetModeNAT
	}
	switch c.NetworkMode {
	case NetModeNAT, NetModeWireGuard, NetModeNone, NetModeLink:
	default:
		return fmt.Errorf("%w: unsupported network mode %q", ErrInvalidConfig, c.NetworkMode)
	}
	if c.NetworkMode == NetModeLink {
		if c.LinkConn == nil {
			return fmt.Errorf("%w: network mode %q requires LinkConn", ErrInvalidConfig, NetModeLink)
		}
		if err := netbackend.ValidatePacketLinkConn(c.LinkConn); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidConfig, err)
		}
		if c.LinkMTU != 0 && (c.LinkMTU < netbackend.PacketLinkMinMTU || c.LinkMTU > netbackend.PacketLinkMaxMTU) {
			return fmt.Errorf("%w: LinkMTU %d out of range [%d, %d]", ErrInvalidConfig, c.LinkMTU, netbackend.PacketLinkMinMTU, netbackend.PacketLinkMaxMTU)
		}
		if c.IsolateLAN {
			return fmt.Errorf("%w: IsolateLAN requires network mode %q", ErrInvalidConfig, NetModeNAT)
		}
		if c.StreamInterceptor != nil {
			return fmt.Errorf("%w: StreamInterceptor requires network mode %q", ErrInvalidConfig, NetModeNAT)
		}
		if c.WireGuardConfig != nil || c.WireGuardConfigPath != "" {
			return fmt.Errorf("%w: WireGuardConfig requires network mode %q", ErrInvalidConfig, NetModeWireGuard)
		}
	} else {
		if c.LinkConn != nil {
			return fmt.Errorf("%w: LinkConn requires network mode %q", ErrInvalidConfig, NetModeLink)
		}
		if c.LinkMTU != 0 {
			return fmt.Errorf("%w: LinkMTU requires network mode %q", ErrInvalidConfig, NetModeLink)
		}
	}
	if err := c.validateExtraLinks(); err != nil {
		return err
	}
	if err := c.NetworkBandwidth.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	if c.NetworkMode != NetModeNAT && c.NetworkBandwidth != (netbackend.BandwidthRates{}) {
		return fmt.Errorf("%w: network bandwidth limits require -net=nat", ErrInvalidConfig)
	}
	if c.TCPEgressFilter != nil && c.NetworkMode != NetModeNAT {
		return fmt.Errorf("%w: TCPEgressFilter requires network mode %q", ErrInvalidConfig, NetModeNAT)
	}
	if c.TCPEgressReset && c.TCPEgressFilter == nil {
		return fmt.Errorf("%w: TCPEgressReset requires TCPEgressFilter", ErrInvalidConfig)
	}
	if c.UDPEgressFilter != nil && c.NetworkMode != NetModeNAT {
		return fmt.Errorf("%w: UDPEgressFilter requires network mode %q", ErrInvalidConfig, NetModeNAT)
	}
	if c.UDPEgressFlowFilter != nil && c.NetworkMode != NetModeNAT {
		return fmt.Errorf("%w: UDPEgressFlowFilter requires network mode %q", ErrInvalidConfig, NetModeNAT)
	}
	if c.LookupHost != nil && c.NetworkMode != NetModeNAT {
		return fmt.Errorf("%w: LookupHost requires network mode %q", ErrInvalidConfig, NetModeNAT)
	}
	if hasDNSStubs && c.NetworkMode != NetModeNAT {
		return fmt.Errorf("%w: DNSStubAddrs requires network mode %q", ErrInvalidConfig, NetModeNAT)
	}
	if len(c.IsolateLANAllow) > 0 {
		if c.NetworkMode != NetModeNAT {
			return fmt.Errorf("%w: IsolateLANAllow requires network mode %q", ErrInvalidConfig, NetModeNAT)
		}
		if !c.IsolateLAN {
			return fmt.Errorf("%w: IsolateLANAllow requires IsolateLAN", ErrInvalidConfig)
		}
		if err := netbackend.ValidateIsolateLANAllow(c.IsolateLANAllow); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidConfig, err)
		}
	}
	if c.StreamInterceptor != nil && c.NetworkBandwidth != (netbackend.BandwidthRates{}) {
		return fmt.Errorf("%w: NAT bandwidth limits and a custom stream interceptor cannot be combined", ErrInvalidConfig)
	}
	if c.LookupHost != nil && c.NetworkBandwidth != (netbackend.BandwidthRates{}) {
		return fmt.Errorf("%w: NAT bandwidth limits and a custom host lookup cannot be combined", ErrInvalidConfig)
	}
	if c.NetworkPolicy != nil {
		if c.NetworkMode != NetModeNAT || c.StreamInterceptor != nil || c.LookupHost != nil {
			return fmt.Errorf("%w: NAT policy requires NAT without a custom stream interceptor or host lookup", ErrInvalidConfig)
		}
		compiled, err := netbackend.CompileNATPolicy(c.NetworkPolicy)
		if err != nil {
			return fmt.Errorf("%w: NAT policy: %w", ErrInvalidConfig, err)
		}
		c.compiledNATPolicy = compiled
	}
	hasNetPortForward := false
	for _, pf := range c.PortForwards {
		if pf.GuestSocket != "" {
			if pf.GuestPort != 0 {
				return fmt.Errorf("%w: guest Unix socket %s cannot also set GuestPort %d", ErrInvalidConfig, pf.GuestSocket, pf.GuestPort)
			}
			if pf.Protocol != "" && pf.Protocol != "unix" {
				return fmt.Errorf("%w: guest Unix socket %s requires protocol unix, not %s", ErrInvalidConfig, pf.GuestSocket, pf.Protocol)
			}
			if err := netbackend.ValidateGuestUnixSocketPath(pf.GuestSocket); err != nil {
				return fmt.Errorf("%w: invalid guest Unix socket %q: %w", ErrInvalidConfig, pf.GuestSocket, err)
			}
			continue
		}
		hasNetPortForward = true
		if pf.HostSocket != "" && pf.Protocol != "" && pf.Protocol != "tcp" {
			return fmt.Errorf("%w: the Unix socket %s forwards tcp only, not %s", ErrInvalidConfig, pf.HostSocket, pf.Protocol)
		}
	}
	if hasNetPortForward && c.NetworkMode != NetModeNAT {
		return fmt.Errorf("%w: port forwards need network mode %q, got %q", ErrInvalidConfig, NetModeNAT, c.NetworkMode)
	}
	if len(c.UnixForwards) > 0 {
		seen := make(map[string]struct{}, len(c.UnixForwards))
		for i := range c.UnixForwards {
			uf := &c.UnixForwards[i]
			if err := validateUnixForwardGuestPath(uf.GuestPath); err != nil {
				return fmt.Errorf("%w: unix forward guest path %q: %w", ErrInvalidConfig, uf.GuestPath, err)
			}
			if _, dup := seen[uf.GuestPath]; dup {
				return fmt.Errorf("%w: duplicate unix forward guest path %q", ErrInvalidConfig, uf.GuestPath)
			}
			seen[uf.GuestPath] = struct{}{}
			if uf.Mode > 0o777 {
				return fmt.Errorf("%w: unix forward mode %#o out of range [0, 0777]", ErrInvalidConfig, uf.Mode)
			}
			if uf.Dial == nil {
				if strings.TrimSpace(uf.HostSocket) == "" {
					return fmt.Errorf("%w: unix forward %q requires HostSocket or Dial", ErrInvalidConfig, uf.GuestPath)
				}
				if !c.DisableHostLockdown {
					return fmt.Errorf("%w: unix forward %q without a pre-lockdown Dial callback is denied under host lockdown; use rungvx --unix-forward, the net.unix_forward control RPC, or DisableHostLockdown", ErrInvalidConfig, uf.GuestPath)
				}
			}
		}
	}
	if c.NetworkMode == NetModeWireGuard && c.WireGuardConfig == nil && c.WireGuardConfigPath == "" {
		return fmt.Errorf("%w: network mode %q needs WireGuardConfig or WireGuardConfigPath", ErrInvalidConfig, NetModeWireGuard)
	}

	if _, _, _, err := splitUserSpec(c.User); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	if c.Umask != nil {
		if *c.Umask > 0o777 {
			return fmt.Errorf("%w: Umask %#o out of range [0, 0777]", ErrInvalidConfig, *c.Umask)
		}
		mask := *c.Umask
		c.Umask = &mask
	}
	if c.Name != "" && !containerNamePattern.MatchString(c.Name) {
		return fmt.Errorf("%w: invalid container name %q (want [a-zA-Z0-9][a-zA-Z0-9_.-]+)", ErrInvalidConfig, c.Name)
	}
	if c.Hostname == "" {
		c.Hostname = defaultHostname
	}
	if !hostnamePattern.MatchString(c.Hostname) {
		return fmt.Errorf("%w: invalid hostname %q (want 1 to 64 characters from a-z, A-Z, 0-9, dot, and hyphen)", ErrInvalidConfig, c.Hostname)
	}
	if m := c.Resources.MemoryBytes; m < 0 || (m > 0 && m < MinMemoryLimit) {
		return fmt.Errorf("%w: memory limit %d bytes is invalid: use 0 or at least %d", ErrInvalidConfig, m, MinMemoryLimit)
	}
	if q := c.Resources.CPUMillis; q < 0 || q > int64(runtime.NumCPU())*1000 {
		return fmt.Errorf("%w: CPU quota %d is invalid: use 0 to %d thousandths of a CPU", ErrInvalidConfig, q, runtime.NumCPU()*1000)
	}
	const maxPidsLimit = 4 * 1024 * 1024
	if p := c.Resources.PidsLimit; p < 0 || p > maxPidsLimit {
		return fmt.Errorf("%w: pids limit %d out of range [0, %d]", ErrInvalidConfig, p, maxPidsLimit)
	}
	if err := validateIOUringLimits(c.IOUring.Limits); err != nil {
		return err
	}
	ctrlPolicy, err := control.ParsePolicy(string(c.ControlPolicy))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	c.ControlPolicy = ctrlPolicy
	ln := c.ControlListener
	if ln == nil {
		ln = c.CheckpointListener
	}
	if ln != nil && c.ControlToken == "" && (runtime.GOOS == "windows" || ln.Addr().Network() != "unix") {
		return fmt.Errorf("%w: this control listener requires a control token", ErrInvalidConfig)
	}
	if err := control.ValidateDisableList(c.ControlDisable); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	if c.AllowPacketSocketWrite && !c.NetRaw {
		return fmt.Errorf("%w: packet socket writes need NetRaw", ErrInvalidConfig)
	}
	if c.NFTables && !c.NetRaw {
		return fmt.Errorf("%w: nftables needs NetRaw", ErrInvalidConfig)
	}
	if c.NFTables && c.CheckpointDir != "" {
		return fmt.Errorf("%w: nftables does not support checkpoints", ErrInvalidConfig)
	}
	if c.PublishAll && c.NetworkMode != NetModeNAT {
		return fmt.Errorf("%w: publishing the exposed ports needs network mode %q, got %q", ErrInvalidConfig, NetModeNAT, c.NetworkMode)
	}
	if c.AutoPublishPorts && c.NetworkMode != NetModeNAT {
		return fmt.Errorf("%w: auto-publishing guest ports needs network mode %q, got %q", ErrInvalidConfig, NetModeNAT, c.NetworkMode)
	}
	if c.AutoPublishAddr != "" {
		if !c.AutoPublishPorts {
			return fmt.Errorf("%w: AutoPublishAddr requires AutoPublishPorts", ErrInvalidConfig)
		}
		addr, err := parseBareIPAddr(c.AutoPublishAddr)
		if err != nil {
			return fmt.Errorf("%w: invalid AutoPublishAddr %q: %w", ErrInvalidConfig, c.AutoPublishAddr, err)
		}
		c.AutoPublishAddr = addr.String()
	}
	if c.DynamicPorts && c.NetworkMode != NetModeNAT {
		return fmt.Errorf("%w: dynamic port publishing needs network mode %q, got %q", ErrInvalidConfig, NetModeNAT, c.NetworkMode)
	}
	if len(c.DynamicPortAddrs) > 0 {
		if c.NetworkMode != NetModeNAT {
			return fmt.Errorf("%w: dynamic port bind addresses need network mode %q, got %q", ErrInvalidConfig, NetModeNAT, c.NetworkMode)
		}
		normalized := make([]string, 0, len(c.DynamicPortAddrs))
		for _, raw := range c.DynamicPortAddrs {
			addr, err := parseBareIPAddr(raw)
			if err != nil {
				return fmt.Errorf("%w: invalid DynamicPortAddrs entry %q: %w", ErrInvalidConfig, raw, err)
			}
			s := addr.String()
			if !slices.Contains(normalized, s) {
				normalized = append(normalized, s)
			}
		}
		c.DynamicPortAddrs = normalized
	}
	if c.HostIdentity {
		if strings.TrimSpace(c.User) != "" {
			return fmt.Errorf("%w: HostIdentity excludes User", ErrInvalidConfig)
		}
		if runtime.GOOS == "windows" {
			return fmt.Errorf("%w: HostIdentity is not supported on Windows hosts", ErrInvalidConfig)
		}
	}
	if err := c.validateMounts(); err != nil {
		return err
	}
	if err := c.validateRootVolume(hasManifestLayers); err != nil {
		return err
	}

	if c.Stdout == nil {
		c.Stdout = os.Stdout
	}
	if c.Stderr == nil {
		c.Stderr = os.Stderr
	}
	if c.WorkDir == "" {
		if c.WorkspacePath != "" {
			c.WorkDir = "/workspace"
		} else {
			c.WorkDir = "/"
		}
	}
	return nil
}

func validateIOUringLimits(l IOUringLimits) error {
	if l.MaxRings < 0 {
		return fmt.Errorf("%w: io_uring MaxRings %d must not be negative", ErrInvalidConfig, l.MaxRings)
	}
	if l.MaxInflight < 0 {
		return fmt.Errorf("%w: io_uring MaxInflight %d must not be negative", ErrInvalidConfig, l.MaxInflight)
	}
	if l.MaxWorkers < 0 {
		return fmt.Errorf("%w: io_uring MaxWorkers %d must not be negative", ErrInvalidConfig, l.MaxWorkers)
	}
	if l.MaxSQPollRings < 0 {
		return fmt.Errorf("%w: io_uring MaxSQPollRings %d must not be negative", ErrInvalidConfig, l.MaxSQPollRings)
	}
	if l.MaxRegisteredBufferBytes < 0 {
		return fmt.Errorf("%w: io_uring MaxRegisteredBufferBytes %d must not be negative", ErrInvalidConfig, l.MaxRegisteredBufferBytes)
	}
	return nil
}

func parseBareIPAddr(raw string) (netip.Addr, error) {
	s := strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, errors.New("want a bare IP literal without port or zone")
	}
	return addr.Unmap(), nil
}

// ParseUmask parses an octal file mode creation mask in [0000, 0777].
func ParseUmask(spec string) (uint32, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return 0, errors.New("umask must not be empty")
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '7' {
			return 0, fmt.Errorf("invalid umask %q (want octal 0000..0777)", spec)
		}
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v > 0o777 {
		return 0, fmt.Errorf("invalid umask %q (want octal 0000..0777)", spec)
	}
	return uint32(v), nil
}
