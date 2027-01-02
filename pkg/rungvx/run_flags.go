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

package rungvx

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"z.gfire.dev/gvx/internal/kvspec"
	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/gvx/tuning"
)

// multiStringFlag collects a repeatable flag and splits each value at commas.
type multiStringFlag []string

func (m *multiStringFlag) String() string {
	return strings.Join(*m, ",")
}

func (m *multiStringFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			*m = append(*m, trimmed)
		}
	}
	return nil
}

// listFlag collects a repeatable flag and keeps each value whole.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, " ") }

func (l *listFlag) Set(val string) error {
	*l = append(*l, val)
	return nil
}

// expandShortClusters splits short-flag clusters and attached values before
// "--" or the first positional target.
func expandShortClusters(args []string) []string {
	fs := flag.NewFlagSet("rungvx", flag.ContinueOnError)
	registerSandboxFlags(fs, flagDefaults{includeEntrypoint: true, includeCPUProfile: true})
	return normalizeRunArgs(fs, args)
}

func parseBackend(v string) (gvx.PlatformType, error) {
	switch b := gvx.PlatformType(strings.ToLower(strings.TrimSpace(v))); b {
	case gvx.PlatformAuto, gvx.PlatformWHPX, gvx.PlatformHVF, gvx.PlatformSystrap, gvx.PlatformKVM:
		return b, nil
	default:
		return "", fmt.Errorf("unsupported execution backend %q (want auto, whpx, hvf, kvm, or systrap)", v)
	}
}

func parseImagePlatformArch(v string) (string, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	parts := strings.Split(v, "/")
	if len(parts) < 2 || len(parts) > 3 || parts[0] != "linux" || (parts[1] != "amd64" && parts[1] != "arm64") {
		return "", fmt.Errorf("unsupported image platform %q (want linux/amd64 or linux/arm64)", v)
	}
	return parts[1], nil
}

// splitPlatform separates a Docker image platform ("linux/arm64") from a gvx
// execution backend ("systrap"). A value with a slash names an image platform.
func splitPlatform(v string) (backend gvx.PlatformType, arch string, err error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if !strings.Contains(v, "/") {
		b, err := parseBackend(v)
		if err != nil {
			return "", "", err
		}
		return b, "", nil
	}
	arch, err = parseImagePlatformArch(v)
	if err != nil {
		return "", "", err
	}
	return gvx.PlatformAuto, arch, nil
}

// networkSpec holds the parsed result of a -net / --network flag value.
type networkSpec struct {
	mode          gvx.NetworkMode
	linkSocket    string
	wgConf        string
	isolateLAN    bool
	isolateLANSet bool
	natPolicyFile string
	txBPS         uint64
	txBPSSet      bool
	rxBPS         uint64
	rxBPSSet      bool
	eth0          gvx.Eth0Link
	captureFile   string
}

// parseNetworkSpec maps a CLI -net / --network value to a gvx network mode and
// backend-specific options. An empty value selects the NAT default.
func parseNetworkSpec(v string) (networkSpec, error) {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return networkSpec{mode: gvx.NetModeNAT}, nil
	}
	fields, err := kvspec.Parse(trimmed)
	if err != nil {
		return networkSpec{}, err
	}
	if fields[0].HasValue {
		return networkSpec{}, fmt.Errorf("unknown network %q: use nat (or bridge), wg, none, or link,layer=l3,socket=PATH", trimmed)
	}
	mode := strings.ToLower(fields[0].Key)
	switch mode {
	case "bridge", "default", string(gvx.NetModeNAT):
		return parseNATNetworkOptions(fields[1:])
	case string(gvx.NetModeWireGuard):
		return parseWireGuardNetworkOptions(fields[1:])
	case string(gvx.NetModeLink):
		sock, err := parseLinkNetworkOptions(fields[1:])
		if err != nil {
			return networkSpec{}, err
		}
		return networkSpec{mode: gvx.NetModeLink, linkSocket: sock}, nil
	case string(gvx.NetModeNone):
		if len(fields) > 1 {
			return networkSpec{}, fmt.Errorf("network %q does not accept options", mode)
		}
		return networkSpec{mode: gvx.NetModeNone}, nil
	case "host":
		return networkSpec{}, fmt.Errorf("network %q is not available: the guest has its own network stack; publish guest ports with --auto-publish or -p, and reach host services at host.docker.internal", mode)
	}
	if mode == "container" || strings.HasPrefix(mode, "container:") {
		return networkSpec{}, fmt.Errorf("network %q is not available: the guest has its own network stack", mode)
	}
	return networkSpec{}, fmt.Errorf("unknown network %q: use nat (or bridge), wg, none, or link,layer=l3,socket=PATH", mode)
}

// parseNATNetworkOptions validates options for
// -net=nat[,isolate-lan[=BOOL]][,policy=FILE][,tx-bps=N][,rx-bps=N]
// [,eth0-tx-bps=N][,eth0-rx-bps=N][,eth0-delay=DURATION][,capture=FILE].
func parseNATNetworkOptions(fields []kvspec.Field) (networkSpec, error) {
	spec := networkSpec{mode: gvx.NetModeNAT}
	var seenPolicy bool
	seen := map[string]bool{}
	for _, field := range fields {
		key := strings.ToLower(field.Key)
		switch key {
		case "isolate-lan":
			if spec.isolateLANSet {
				return networkSpec{}, fmt.Errorf("duplicate nat network option %q", key)
			}
			spec.isolateLANSet = true
			if !field.HasValue {
				spec.isolateLAN = true
				continue
			}
			raw := strings.TrimSpace(field.Value)
			if raw == "" {
				return networkSpec{}, fmt.Errorf("nat network option %q must not be empty", key)
			}
			val, err := strconv.ParseBool(raw)
			if err != nil {
				return networkSpec{}, fmt.Errorf("invalid nat network option %s=%q: want true or false", key, field.Value)
			}
			spec.isolateLAN = val
		case "policy":
			if !field.HasValue {
				return networkSpec{}, fmt.Errorf("nat network option %q must use key=value syntax", key)
			}
			if seenPolicy {
				return networkSpec{}, fmt.Errorf("duplicate nat network option %q", key)
			}
			seenPolicy = true
			if strings.TrimSpace(field.Value) == "" {
				return networkSpec{}, fmt.Errorf("nat network option %q must not be empty", key)
			}
			spec.natPolicyFile = field.Value
		case "tx-bps", "rx-bps":
			if !field.HasValue {
				return networkSpec{}, fmt.Errorf("nat network option %q must use key=value syntax", key)
			}
			isTX := key == "tx-bps"
			if (isTX && spec.txBPSSet) || (!isTX && spec.rxBPSSet) {
				return networkSpec{}, fmt.Errorf("duplicate nat network option %q", key)
			}
			raw := strings.TrimSpace(field.Value)
			if raw == "" {
				return networkSpec{}, fmt.Errorf("nat network option %q must not be empty", key)
			}
			bps, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				return networkSpec{}, fmt.Errorf("invalid nat network option %s=%q: want non-negative integer", key, field.Value)
			}
			if isTX {
				spec.txBPS = bps
				spec.txBPSSet = true
			} else {
				spec.rxBPS = bps
				spec.rxBPSSet = true
			}
		case "eth0-tx-bps", "eth0-rx-bps", "eth0-delay", "capture":
			raw, err := natOptionValue(field, seen[key])
			if err != nil {
				return networkSpec{}, err
			}
			seen[key] = true
			form := "a non-negative integer"
			switch key {
			case "eth0-tx-bps":
				spec.eth0.TXBPS, err = strconv.ParseUint(raw, 10, 64)
			case "eth0-rx-bps":
				spec.eth0.RXBPS, err = strconv.ParseUint(raw, 10, 64)
			case "eth0-delay":
				form = "a duration such as 150ms"
				spec.eth0.Delay, err = time.ParseDuration(raw)
			case "capture":
				spec.captureFile = raw
			}
			if err != nil {
				return networkSpec{}, fmt.Errorf("invalid nat network option %s=%q: want %s", key, raw, form)
			}
		default:
			return networkSpec{}, fmt.Errorf("unknown nat network option %q", key)
		}
	}
	return spec, nil
}

// natOptionValue returns the value of an option that needs one and that occurs one time.
func natOptionValue(field kvspec.Field, seen bool) (string, error) {
	key := strings.ToLower(field.Key)
	switch raw := strings.TrimSpace(field.Value); {
	case !field.HasValue:
		return "", fmt.Errorf("nat network option %q must use key=value syntax", key)
	case seen:
		return "", fmt.Errorf("duplicate nat network option %q", key)
	case raw == "":
		return "", fmt.Errorf("nat network option %q must not be empty", key)
	default:
		return raw, nil
	}
}

// parseWireGuardNetworkOptions validates options for -net=wg[,conf=FILE].
func parseWireGuardNetworkOptions(fields []kvspec.Field) (networkSpec, error) {
	spec := networkSpec{mode: gvx.NetModeWireGuard}
	var seenConf bool
	for _, field := range fields {
		if !field.HasValue {
			return networkSpec{}, fmt.Errorf("wg network option %q must use key=value syntax", field.Key)
		}
		key := strings.ToLower(field.Key)
		switch key {
		case "conf":
			if seenConf {
				return networkSpec{}, fmt.Errorf("duplicate wg network option %q", key)
			}
			seenConf = true
			if strings.TrimSpace(field.Value) == "" {
				return networkSpec{}, fmt.Errorf("wg network option %q must not be empty", key)
			}
			spec.wgConf = field.Value
		default:
			return networkSpec{}, fmt.Errorf("unknown wg network option %q", key)
		}
	}
	return spec, nil
}

// parseLinkNetworkOptions validates parsed key=value options for
// -net=link,layer=l3,socket=PATH.
func parseLinkNetworkOptions(fields []kvspec.Field) (string, error) {
	if len(fields) == 0 {
		return "", fmt.Errorf("network %q requires options: use link,layer=l3,socket=PATH", gvx.NetModeLink)
	}
	var seenLayer, seenSocket bool
	var socketPath string
	for _, field := range fields {
		if !field.HasValue {
			return "", fmt.Errorf("link network option %q must use key=value syntax", field.Key)
		}
		key := strings.ToLower(field.Key)
		switch key {
		case "layer":
			if seenLayer {
				return "", fmt.Errorf("duplicate link network option %q", key)
			}
			seenLayer = true
			val := strings.TrimSpace(field.Value)
			switch strings.ToLower(val) {
			case "l3":
			case "l2":
				return "", fmt.Errorf("link network layer %q is not yet supported; use layer=l3", "l2")
			case "":
				return "", fmt.Errorf("link network option %q must not be empty", key)
			default:
				return "", fmt.Errorf("unsupported link network layer %q; use l3", val)
			}
		case "socket":
			if seenSocket {
				return "", fmt.Errorf("duplicate link network option %q", key)
			}
			seenSocket = true
			if strings.TrimSpace(field.Value) == "" {
				return "", fmt.Errorf("link network option %q must not be empty", key)
			}
			socketPath = field.Value
		default:
			return "", fmt.Errorf("unknown link network option %q", key)
		}
	}
	if !seenLayer {
		return "", fmt.Errorf("link network requires layer=l3")
	}
	if !seenSocket {
		return "", fmt.Errorf("link network requires socket=PATH")
	}
	return socketPath, nil
}

// flagDefaults configures the subcommand-specific flag defaults and aliases
// shared between `rungvx run` and `rungvx restore`.
type flagDefaults struct {
	archDefault       string
	netDefault        string
	includeEntrypoint bool
	// includeCPUProfile registers --cpu-profile. A restore keeps the CPU
	// features of its bundle, so only `rungvx run` sets it.
	includeCPUProfile bool
}

// sandboxFlagValues holds raw flag values bound to a FlagSet before validation.
type sandboxFlagValues struct {
	platform               string
	backend                string
	allowUnconfinedSystrap bool
	arch                   string
	cpuProfile             string
	net                    string
	isolateLAN             bool
	netTXBPS               uint64
	netRXBPS               uint64
	natPolicyFile          string
	privileged             bool
	netRaw                 bool
	packetWrite            bool
	allowSUID              bool
	wgConf                 string
	wgConfigAlias          string
	image                  string
	bin                    string
	workspace              string
	readOnly               bool
	workDir                string
	cacheDir               string
	volumeDir              string
	keepBlobs              bool
	registryURL            string
	hostDNS                *multiStringFlag
	pull                   string
	lockdown               bool
	tty                    bool
	it                     bool
	detach                 bool
	publishAll             bool
	autoPublish            bool
	autoPublishAddr        string
	envFlags               listFlag
	envFileFlags           listFlag
	entrypoint             string
	user                   string
	umask                  string
	hostname               string
	name                   string
	memory                 string
	cpus                   string
	pidsLimit              int64
	hostCACerts            bool
	readOnlyRoot           bool
	androidDevices         bool
	rootVolume             string
	volumeFlags            listFlag
	mountFlags             listFlag
	tmpfsFlags             listFlag
	tune                   *tuneFlags
	portSpecs              multiStringFlag
	unixForwardSpecs       listFlag
	linkNICSpecs           listFlag
	checkpointDir          string
	controlSocket          string
	controlAuto            bool
	controlPolicy          string
	controlDisable         multiStringFlag
	controlTokenFile       string
	dnsStubs               multiStringFlag
	dynamicPorts           bool
	dynamicPortAddrs       multiStringFlag
	allowVolumeAttach      bool
	allowBindAttach        bool
	ioUring                bool
}

func registerAlias(names []string, define func(name string)) {
	for _, n := range names {
		define(n)
	}
}

// registerSandboxFlags binds all sandbox CLI flags onto fs and returns their raw value holders.
func registerSandboxFlags(fs *flag.FlagSet, defs flagDefaults) *sandboxFlagValues {
	f := &sandboxFlagValues{}
	f.registerPlatformAndNetFlags(fs, defs)
	f.registerTargetAndMountFlags(fs)
	f.registerIdentityAndEnvFlags(fs, defs)
	f.registerResourceAndCheckpointFlags(fs)
	return f
}

func (f *sandboxFlagValues) registerPlatformAndNetFlags(fs *flag.FlagSet, defs flagDefaults) {
	fs.StringVar(&f.platform, "platform", string(gvx.PlatformAuto), "Execution backend (auto, whpx, hvf, kvm, or systrap) or image platform (linux/amd64 or linux/arm64)")
	fs.StringVar(&f.backend, "backend", "", "Execution backend: auto, whpx, hvf, kvm, or systrap")
	fs.BoolVar(&f.allowUnconfinedSystrap, "allow-unconfined-systrap", false, "Allow -platform=auto on Windows to fall back to systrap when whpx is unavailable")
	fs.BoolVar(&f.ioUring, "io-uring", false, "Enable the experimental in-Sentry io_uring engine (default off)")
	fs.StringVar(&f.arch, "arch", defs.archDefault, "Guest Linux architecture: amd64 or arm64")
	if defs.includeCPUProfile {
		fs.StringVar(&f.cpuProfile, "cpu-profile", string(gvx.CPUProfileHost), "CPU features that the guest sees: host, portable, x86-64-v2 or x86-64-v3 (amd64), armv8.0, armv8.1, or armv8.2 (arm64)")
	}
	registerAlias([]string{"net", "network"}, func(n string) {
		fs.StringVar(&f.net, n, defs.netDefault, "Network backend: nat[,isolate-lan,policy=FILE,tx-bps=N,rx-bps=N,eth0-tx-bps=N,eth0-rx-bps=N,eth0-delay=DURATION,capture=FILE] (or bridge), wg[,conf=FILE], none, or link,layer=l3,socket=PATH")
	})
	fs.BoolVar(&f.isolateLAN, "isolate-lan", false, "Deprecated (may be removed in a future release; use -net=nat,isolate-lan): block RFC1918 and loopback LAN destinations in NAT mode")
	fs.Uint64Var(&f.netTXBPS, "net-tx-bps", 0, "Deprecated (may be removed in a future release; use -net=nat,tx-bps=N): NAT bandwidth from guest to host in bits per second (0 for unlimited)")
	fs.Uint64Var(&f.netRXBPS, "net-rx-bps", 0, "Deprecated (may be removed in a future release; use -net=nat,rx-bps=N): NAT bandwidth from host to guest in bits per second (0 for unlimited)")
	fs.StringVar(&f.natPolicyFile, "nat-policy-file", "", "Deprecated (may be removed in a future release; use -net=nat,policy=FILE): read host NAT firewall policy (.json, .yaml, or .yml)")
	fs.BoolVar(&f.privileged, "privileged", true, "Turn on --net-raw, --allow-packet-socket-write, and --allow-suid; --privileged=false turns them off")
	fs.BoolVar(&f.netRaw, "net-raw", true, "Allow raw sockets and iptables in the guest (default from --privileged)")
	fs.BoolVar(&f.packetWrite, "allow-packet-socket-write", true, "Allow writes on AF_PACKET sockets; needs --net-raw (default from --privileged)")
	fs.BoolVar(&f.allowSUID, "allow-suid", true, "Obey the set-user-ID and set-group-ID bits of guest executables (default from --privileged)")
	fs.StringVar(&f.wgConf, "wg-conf", "", "Deprecated (may be removed in a future release; use -net=wg,conf=FILE): path to WireGuard INI configuration file")
	fs.StringVar(&f.wgConfigAlias, "wg-config", "", "Deprecated alias for -wg-conf (may be removed in a future release; use -net=wg,conf=FILE)")
	f.hostDNS = addHostDNSFlag(fs)
	fs.Var(&f.dnsStubs, "dns-stub", "Extra in-guest IPv4 DNS stub listener (IP[:PORT], default port 53, repeatable or comma-separated; NAT mode on run and restore)")
	fs.BoolVar(&f.publishAll, "P", false, "Publish every port that the image exposes to a free port of 127.0.0.1")
	fs.BoolVar(&f.autoPublish, "auto-publish", false, "Automatically publish guest TCP listeners and iptables NAT DNAT ports on host 127.0.0.1 (or --auto-publish-addr)")
	fs.StringVar(&f.autoPublishAddr, "auto-publish-addr", "", "Host IP literal for --auto-publish (defaults to 127.0.0.1; e.g. 0.0.0.0 or a LAN IP)")
	fs.BoolVar(&f.dynamicPorts, "dynamic-ports", false, "Allow runtime loopback port publishing via `rungvx port add` under host lockdown")
	fs.Var(&f.dynamicPortAddrs, "dynamic-ports-addr", "Repeatable host IP literal allowed for runtime `rungvx port add` under host lockdown (e.g. 0.0.0.0 or a LAN IP)")
	registerAlias([]string{"p", "publish"}, func(n string) {
		fs.Var(&f.portSpecs, n, "Publish a guest port or Unix socket: [ip:][hostPort:]guestPort[/proto], unix:HOST_SOCK:guestPort, or unix:HOST_SOCK:unix:GUEST_SOCK")
	})
	fs.Var(&f.unixForwardSpecs, "unix-forward", "Forward a guest Unix socket to a host Unix socket: GUEST_PATH=HOST_SOCKET[,uid=N,gid=N,mode=0600]")
	fs.Var(&f.linkNICSpecs, "link-nic", "Attach an extra L3 packet-link NIC alongside NAT eth0 (name=NAME,socket=PATH[,mtu=N], repeatable; NAT mode on run and restore)")
}

func registerNetworkBandwidthFlags(fs *flag.FlagSet, tx, rx *uint64) {
	fs.Uint64Var(tx, "net-tx-bps", 0, "NAT bandwidth from guest to host in bits per second (0 for unlimited)")
	fs.Uint64Var(rx, "net-rx-bps", 0, "NAT bandwidth from host to guest in bits per second (0 for unlimited)")
}

// captureFile replaces the file at path at the first write. This is before the
// lockdown, when the network of the sandbox starts. So a command that fails
// earlier keeps the capture of an earlier run. The file stays open until the end
// of the program.
type captureFile struct {
	path string
	file *os.File
}

func (c *captureFile) Write(b []byte) (n int, err error) {
	if c.file == nil {
		if c.file, err = os.OpenFile(c.path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600); err != nil {
			return 0, err
		}
	}
	return c.file.Write(b)
}

// registerEth0Flags adds the flags that change the simulated link at eth0.
func registerEth0Flags(fs *flag.FlagSet, link *gvx.Eth0Link) {
	fs.Uint64Var(&link.TXBPS, "eth0-tx-bps", 0, "Speed of eth0 from the guest in bits per second; published ports keep their speed (0 for unlimited)")
	fs.Uint64Var(&link.RXBPS, "eth0-rx-bps", 0, "Speed of eth0 to the guest in bits per second; published ports keep their speed (0 for unlimited)")
	fs.DurationVar(&link.Delay, "eth0-delay", 0, "Time added to each round trip through eth0 (e.g. 150ms; 0 for none)")
}

func (f *sandboxFlagValues) registerTargetAndMountFlags(fs *flag.FlagSet) {
	fs.StringVar(&f.image, "image", "", "OCI image reference or archive path")
	fs.StringVar(&f.bin, "bin", "", "Host path to a Linux ELF64 executable")
	fs.StringVar(&f.workspace, "workspace", "", "Host directory mounted at /workspace")
	registerAlias([]string{"workdir", "w"}, func(n string) {
		fs.StringVar(&f.workDir, n, "", "Initial guest working directory")
	})
	fs.BoolVar(&f.readOnly, "ro", false, "Mount /workspace read-only")
	fs.StringVar(&f.cacheDir, "cache-dir", "", "EROFS layer cache directory (also sets named volumes to DIR/volumes unless -volume-dir is set)")
	fs.StringVar(&f.volumeDir, "volume-dir", "", "Named volume directory (overrides -cache-dir and GVX_VOLUME_DIR)")
	fs.BoolVar(&f.keepBlobs, "keep-blobs", defaultKeepBlobs(), keepBlobsUsage)
	fs.StringVar(&f.registryURL, "registry-url", "", "OCI registry base URL")
	fs.StringVar(&f.pull, "pull", string(gvx.PullMissing), "Pull the image: missing (use the cache first, the default), always (ask the registry first), or never (cache only)")
	fs.BoolVar(&f.hostCACerts, "host-ca-certs", false, "Make the guest trust the root certificates that the host trusts")
	fs.BoolVar(&f.readOnlyRoot, "read-only", false, "Mount the root file system of the guest read-only")
	fs.BoolVar(&f.androidDevices, "android-devices", false, "Register the Android devices for Android guests: binderfs, /dev/ashmem, /dev/hw_random, /dev/dma_heap/system, /dev/loop-control, and /dev/loop0 to /dev/loop7. It also adds the ext4 type for loop-device images, the uevent sender of the loop disks, and the /proc/pressure, /proc/vmstat, and /proc/zoneinfo files. It also changes guest kernel behavior. With this option, the guest kernel accepts BPF commands but runs no program that bpf(2) loads, and it reports release 5.4.289-gvisor. It stores real-time policies without effect, and it clears two PR_SET_SECUREBITS lock bits. The kernel does not enforce those lock bits. Off by default. The sandbox refuses checkpoint and restore. See docs/android-guest.md.")
	fs.StringVar(&f.rootVolume, "rootfs-volume", "", "Persistent ext4lite volume name or .ext4 image path for the container rootfs")
	registerAlias([]string{"v", "volume"}, func(n string) {
		fs.Var(&f.volumeFlags, n, "Mount a host directory, one host file, or a named volume (an ext4 image file): src:dst[:ro|rw]")
	})
	fs.Var(&f.mountFlags, "mount", "Mount with Docker syntax: type=bind|volume|tmpfs|overlay,src=...,dst=...[,upper=...][,size=...][,ephemeral][,noatime][,tmpfs-size=...][,readonly][,driver=ext4lite|hostfs][,symlinks=virtual|contained|host][,perms=virtual|host][,meta-dir=...][,scratch]")
	fs.Var(&f.tmpfsFlags, "tmpfs", "Mount a tmpfs: /path[:size=64m,ro]")
}

func (f *sandboxFlagValues) registerIdentityAndEnvFlags(fs *flag.FlagSet, defs flagDefaults) {
	fs.BoolVar(&f.lockdown, "lockdown", true, "Lock down the host process before guest entry (RestrictedToken and JobObject, or Seatbelt); use -lockdown=false to opt out")
	fs.BoolVar(&f.tty, "t", false, "Allocate a pseudo-TTY for guest stdio")
	fs.Bool("i", false, "Keep STDIN open (the guest always reads the standard input of rungvx)")
	fs.BoolVar(&f.it, "it", false, "Allocate an interactive pseudo-TTY for guest stdio")
	fs.BoolVar(&f.detach, "d", false, "Run in the background (not supported: a run has no daemon)")
	fs.Bool("rm", false, "Remove the container at exit (every run does this)")
	registerAlias([]string{"e", "env"}, func(n string) {
		fs.Var(&f.envFlags, n, "Set an environment variable: KEY=VALUE, or KEY to copy it from the host")
	})
	fs.Var(&f.envFileFlags, "env-file", "Read environment variables from a file")
	if defs.includeEntrypoint {
		fs.StringVar(&f.entrypoint, "entrypoint", "", "Replace the image entrypoint; an empty value clears it")
	}
	registerAlias([]string{"u", "user"}, func(n string) {
		fs.StringVar(&f.user, n, "", `Run as user[:group] by name or ID, or "host" on Unix hosts for the host user and groups`)
	})
	fs.StringVar(&f.umask, "umask", "", "Initial guest umask in octal (e.g. 0002 or 0022) or \"host\" to inherit the host process umask")
	registerAlias([]string{"h", "hostname"}, func(n string) {
		fs.StringVar(&f.hostname, n, "", "Guest hostname")
	})
	fs.StringVar(&f.name, "name", "", "Container name")
}

func (f *sandboxFlagValues) registerResourceAndCheckpointFlags(fs *flag.FlagSet) {
	registerAlias([]string{"m", "memory"}, func(n string) {
		fs.StringVar(&f.memory, n, "", "Memory limit, such as 512m or 1g")
	})
	fs.StringVar(&f.cpus, "cpus", "", "CPU quota, such as 1.5")
	fs.Int64Var(&f.pidsLimit, "pids-limit", 0, "Maximum number of guest processes/tasks (0 means unlimited)")
	f.tune = addTuneFlags(fs)
	fs.StringVar(&f.checkpointDir, "checkpoint-dir", "", "Host directory pre-opened before lockdown for checkpoint output")
	registerAlias([]string{"control-socket", "S"}, func(n string) {
		fs.StringVar(&f.controlSocket, n, "", "Host path or loopback address for the control listener")
	})
	fs.BoolVar(&f.controlAuto, "control", false, "Bind an owner-only control socket automatically for --name")
	fs.StringVar(&f.controlPolicy, "control-policy", string(control.PolicyDefault), "Control capability profile: default, readonly, or checkpoint-only")
	fs.Var(&f.controlDisable, "control-disable", "Comma-separated control capabilities or groups to disable (e.g. exec,net.dial)")
	fs.StringVar(&f.controlTokenFile, "control-token-file", "", "Path for the control authentication token file (forces token auth on POSIX Unix sockets)")
	fs.BoolVar(&f.allowVolumeAttach, "allow-volume-attach", false, "Allow POSIX SCM_RIGHTS ext4lite volume attachment via `rungvx mount add --type volume` under lockdown")
	fs.BoolVar(&f.allowBindAttach, "allow-bind-attach", false, "Allow hostfs bind attachment via POSIX SCM_RIGHTS under lockdown (on Linux, skips Landlock for boot-time and runtime binds while keeping seccomp)")
}

// buildPortForwards parses repeatable -p / --publish flags with tuning applied.
func (f *sandboxFlagValues) buildPortForwards(tuned tuning.Values) ([]gvx.PortForward, error) {
	var portForwards []gvx.PortForward
	for _, spec := range f.portSpecs {
		pfs, err := gvx.ParsePortForwardsWith(spec, tuned)
		if err != nil {
			return nil, err
		}
		portForwards = append(portForwards, pfs...)
	}
	return portForwards, nil
}

// buildEnvv loads --env-file entries followed by -e / --env overrides.
func (f *sandboxFlagValues) buildEnvv() ([]string, error) {
	var envv []string
	for _, path := range f.envFileFlags {
		entries, err := readEnvFile(path)
		if err != nil {
			return nil, fmt.Errorf("--env-file %s: %w", path, err)
		}
		envv = append(envv, entries...)
	}
	for _, entry := range f.envFlags {
		kv, ok, err := resolveEnvEntry(entry, os.LookupEnv)
		if err != nil {
			return nil, fmt.Errorf("-e: %w", err)
		}
		if ok {
			envv = append(envv, kv)
		}
	}
	return envv, nil
}

// buildMounts parses -v, --mount, and --tmpfs specifications in flag order.
func (f *sandboxFlagValues) buildMounts() ([]gvx.Mount, error) {
	var mounts []gvx.Mount
	for _, spec := range f.volumeFlags {
		m, err := gvx.ParseVolume(spec)
		if err != nil {
			return nil, fmt.Errorf("-v: %w", err)
		}
		mounts = append(mounts, m)
	}
	for _, spec := range f.mountFlags {
		m, err := gvx.ParseMount(spec)
		if err != nil {
			return nil, fmt.Errorf("--mount: %w", err)
		}
		mounts = append(mounts, m)
	}
	for _, spec := range f.tmpfsFlags {
		m, err := gvx.ParseTmpfs(spec)
		if err != nil {
			return nil, fmt.Errorf("--tmpfs: %w", err)
		}
		mounts = append(mounts, m)
	}
	return mounts, nil
}

// buildResources parses -m / --memory, --cpus, and --pids-limit limits.
func (f *sandboxFlagValues) buildResources() (gvx.Resources, error) {
	var resources gvx.Resources
	if f.memory != "" {
		n, err := gvx.ParseMemory(f.memory)
		if err != nil {
			return gvx.Resources{}, fmt.Errorf("-m: %w", err)
		}
		resources.MemoryBytes = n
	}
	if f.cpus != "" {
		n, err := gvx.ParseCPUs(f.cpus, runtime.NumCPU())
		if err != nil {
			return gvx.Resources{}, fmt.Errorf("--cpus: %w", err)
		}
		resources.CPUMillis = n
	}
	if f.pidsLimit < 0 {
		return gvx.Resources{}, fmt.Errorf("--pids-limit must be >= 0, got %d", f.pidsLimit)
	}
	resources.PidsLimit = f.pidsLimit
	return resources, nil
}

func (f *sandboxFlagValues) resolveControlSocket() (string, error) {
	if s := strings.TrimSpace(f.controlSocket); s != "" {
		return s, nil
	}
	if f.controlAuto {
		name := strings.TrimSpace(f.name)
		if name == "" {
			return "", fmt.Errorf("--control requires --name <NAME> (or specify -S/--control-socket)")
		}
		return control.NamedSocketPath(name)
	}
	return "", nil
}

// resolveBackendAndNetwork validates backend, platform, architecture, network mode, and pull policy.
func (f *sandboxFlagValues) resolveBackendAndNetwork(fs *flag.FlagSet, allowEmptyNet bool) (gvx.PlatformType, string, networkSpec, gvx.PullPolicy, error) {
	backend, imageArch, err := splitPlatform(f.platform)
	if err != nil {
		return "", "", networkSpec{}, "", fmt.Errorf("--platform: %w", err)
	}
	if flagVisited(fs, "backend") || strings.TrimSpace(f.backend) != "" {
		explicitBackend, err := parseBackend(f.backend)
		if err != nil {
			return "", "", networkSpec{}, "", fmt.Errorf("--backend: %w", err)
		}
		if flagVisited(fs, "platform") && imageArch == "" && backend != explicitBackend {
			return "", "", networkSpec{}, "", fmt.Errorf("--backend=%s conflicts with --platform=%s; pass --platform=linux/<arch> with --backend=<engine>", explicitBackend, backend)
		}
		backend = explicitBackend
	}
	arch := strings.ToLower(strings.TrimSpace(f.arch))
	if imageArch != "" {
		if flagVisited(fs, "arch") && arch != "" && arch != imageArch {
			return "", "", networkSpec{}, "", fmt.Errorf("--arch=%s conflicts with --platform=linux/%s", arch, imageArch)
		}
		arch = imageArch
	}
	var netSpec networkSpec
	if !allowEmptyNet || strings.TrimSpace(f.net) != "" {
		netSpec, err = parseNetworkSpec(f.net)
		if err != nil {
			return "", "", networkSpec{}, "", fmt.Errorf("--network: %w", err)
		}
	}
	pullPolicy, err := gvx.ParsePullPolicy(f.pull)
	if err != nil {
		return "", "", networkSpec{}, "", fmt.Errorf("--pull: %q must be always, missing, or never", f.pull)
	}
	return backend, arch, netSpec, pullPolicy, nil
}

type extraLinkSpec struct {
	name   string
	socket string
	mtu    uint32
}

func (f *sandboxFlagValues) parseExtraLinks(netMode gvx.NetworkMode) ([]extraLinkSpec, error) {
	if len(f.linkNICSpecs) == 0 {
		return nil, nil
	}
	if netMode != "" && netMode != gvx.NetModeNAT {
		return nil, fmt.Errorf("--link-nic requires -net=nat")
	}
	if len(f.linkNICSpecs) > gvx.MaxExtraLinks {
		return nil, fmt.Errorf("--link-nic: %d entries exceed limit %d", len(f.linkNICSpecs), gvx.MaxExtraLinks)
	}
	seenNames := make(map[string]struct{}, len(f.linkNICSpecs))
	out := make([]extraLinkSpec, 0, len(f.linkNICSpecs))
	for _, raw := range f.linkNICSpecs {
		spec, err := parseExtraLinkSpec(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := seenNames[spec.name]; dup {
			return nil, fmt.Errorf("--link-nic: duplicate interface name %q", spec.name)
		}
		seenNames[spec.name] = struct{}{}
		out = append(out, spec)
	}
	return out, nil
}

func parseExtraLinkSpec(raw string) (extraLinkSpec, error) {
	fields, err := kvspec.Parse(raw)
	if err != nil {
		return extraLinkSpec{}, fmt.Errorf("--link-nic %q: %w", raw, err)
	}
	var spec extraLinkSpec
	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		if err := applyExtraLinkField(raw, field, seen, &spec); err != nil {
			return extraLinkSpec{}, err
		}
	}
	if spec.name == "" {
		return extraLinkSpec{}, fmt.Errorf("--link-nic %q: missing required name=NAME", raw)
	}
	if err := gvx.ValidateExtraLinkName(spec.name); err != nil {
		return extraLinkSpec{}, fmt.Errorf("--link-nic %q: %w", raw, err)
	}
	if spec.socket == "" {
		return extraLinkSpec{}, fmt.Errorf("--link-nic %q: missing required socket=PATH", raw)
	}
	return spec, nil
}

func applyExtraLinkField(raw string, field kvspec.Field, seen map[string]bool, spec *extraLinkSpec) error {
	if !field.HasValue {
		return fmt.Errorf("--link-nic %q: option %q must use key=value syntax", raw, field.Key)
	}
	key := strings.ToLower(field.Key)
	if seen[key] {
		return fmt.Errorf("--link-nic %q: duplicate option %q", raw, key)
	}
	seen[key] = true
	switch key {
	case "name":
		spec.name = strings.TrimSpace(field.Value)
	case "socket":
		if strings.TrimSpace(field.Value) != "" {
			spec.socket = field.Value
		}
	case "mtu":
		v, err := strconv.ParseUint(strings.TrimSpace(field.Value), 10, 32)
		if err != nil || uint32(v) < gvx.PacketLinkMinMTU || uint32(v) > gvx.PacketLinkMaxMTU {
			return fmt.Errorf("--link-nic %q: invalid mtu %q (want %d..%d)", raw, field.Value, gvx.PacketLinkMinMTU, gvx.PacketLinkMaxMTU)
		}
		spec.mtu = uint32(v)
	default:
		return fmt.Errorf("--link-nic %q: unknown option %q", raw, field.Key)
	}
	return nil
}

// wireGuardPath returns the configured WireGuard config path from -wg-conf or -wg-config.
func (f *sandboxFlagValues) wireGuardPath() string {
	if p := strings.TrimSpace(f.wgConf); p != "" {
		return p
	}
	return strings.TrimSpace(f.wgConfigAlias)
}

// buildBaseConfig validates common flags and constructs a gvx.Config.
func (f *sandboxFlagValues) buildBaseConfig(fs *flag.FlagSet, stdin io.Reader, stdout, stderr io.Writer, allowEmptyNet bool) (gvx.Config, bool, string, error) {
	tuned, err := f.tune.values()
	if err != nil {
		return gvx.Config{}, false, "", err
	}
	if _, err := gvx.ParseHostDNSServers(*f.hostDNS); err != nil {
		return gvx.Config{}, false, "", fmt.Errorf("--host-dns: %w", err)
	}
	dnsStubs, err := gvx.ParseDNSStubAddrs(f.dnsStubs)
	if err != nil {
		return gvx.Config{}, false, "", fmt.Errorf("--dns-stub: %w", err)
	}
	portForwards, err := f.buildPortForwards(tuned)
	if err != nil {
		return gvx.Config{}, false, "", err
	}
	var unixForwards []gvx.UnixForward
	for _, spec := range f.unixForwardSpecs {
		uf, err := gvx.ParseUnixForward(spec)
		if err != nil {
			return gvx.Config{}, false, "", fmt.Errorf("--unix-forward: %w", err)
		}
		unixForwards = append(unixForwards, uf)
	}
	envv, err := f.buildEnvv()
	if err != nil {
		return gvx.Config{}, false, "", err
	}
	mounts, err := f.buildMounts()
	if err != nil {
		return gvx.Config{}, false, "", err
	}
	resources, err := f.buildResources()
	if err != nil {
		return gvx.Config{}, false, "", err
	}
	backend, arch, netSpec, pullPolicy, err := f.resolveBackendAndNetwork(fs, allowEmptyNet)
	if err != nil {
		return gvx.Config{}, false, "", err
	}
	netMode := netSpec.mode
	if len(f.dnsStubs) > 0 && netMode != "" && netMode != gvx.NetModeNAT {
		return gvx.Config{}, false, "", fmt.Errorf("--dns-stub requires -net=nat")
	}
	legacyNATPolicy := flagVisited(fs, "nat-policy-file")
	if netSpec.natPolicyFile != "" && legacyNATPolicy {
		return gvx.Config{}, false, "", fmt.Errorf("--nat-policy-file cannot be combined with -net=nat,policy=...")
	}
	var networkPolicy *gvx.NATPolicyConfig
	if legacyNATPolicy {
		if allowEmptyNet && netMode == "" && !flagVisited(fs, "net") && !flagVisited(fs, "network") {
			netMode = gvx.NetModeNAT
		}
		if netMode != gvx.NetModeNAT {
			return gvx.Config{}, false, "", fmt.Errorf("--nat-policy-file requires -net=nat")
		}
		policy, err := readNATPolicyFile(f.natPolicyFile)
		if err != nil {
			return gvx.Config{}, false, "", fmt.Errorf("--nat-policy-file: %w", err)
		}
		networkPolicy = &policy
	} else if netSpec.natPolicyFile != "" {
		policy, err := readNATPolicyFile(netSpec.natPolicyFile)
		if err != nil {
			return gvx.Config{}, false, "", fmt.Errorf("--network policy: %w", err)
		}
		networkPolicy = &policy
	}

	legacyTX := flagVisited(fs, "net-tx-bps")
	legacyRX := flagVisited(fs, "net-rx-bps")
	if netSpec.txBPSSet && legacyTX {
		return gvx.Config{}, false, "", fmt.Errorf("--net-tx-bps cannot be combined with -net=nat,tx-bps=...")
	}
	if netSpec.rxBPSSet && legacyRX {
		return gvx.Config{}, false, "", fmt.Errorf("--net-rx-bps cannot be combined with -net=nat,rx-bps=...")
	}
	if legacyTX || legacyRX {
		if allowEmptyNet && netMode == "" && !flagVisited(fs, "net") && !flagVisited(fs, "network") {
			// If restore inherits the mode, the bundle must use NAT.
			netMode = gvx.NetModeNAT
		}
		if netMode != gvx.NetModeNAT {
			return gvx.Config{}, false, "", fmt.Errorf("--net-tx-bps and --net-rx-bps require -net=nat")
		}
	}
	txBPS := f.netTXBPS
	if netSpec.txBPSSet {
		txBPS = netSpec.txBPS
	}
	rxBPS := f.netRXBPS
	if netSpec.rxBPSSet {
		rxBPS = netSpec.rxBPS
	}

	legacyIsolateLAN := flagVisited(fs, "isolate-lan")
	if netSpec.isolateLANSet && legacyIsolateLAN {
		return gvx.Config{}, false, "", fmt.Errorf("-isolate-lan cannot be combined with -net=nat,isolate-lan")
	}
	if legacyIsolateLAN && netMode == gvx.NetModeLink {
		return gvx.Config{}, false, "", fmt.Errorf("-isolate-lan cannot be used with -net=link")
	}
	isolateLAN := f.isolateLAN
	if netSpec.isolateLANSet {
		isolateLAN = netSpec.isolateLAN
	}

	legacyWGConf := flagVisited(fs, "wg-conf")
	legacyWGConfig := flagVisited(fs, "wg-config")
	if legacyWGConf && legacyWGConfig {
		return gvx.Config{}, false, "", fmt.Errorf("-wg-conf and -wg-config cannot be combined; use -net=wg,conf=FILE")
	}
	if netSpec.wgConf != "" && (legacyWGConf || legacyWGConfig) {
		return gvx.Config{}, false, "", fmt.Errorf("-wg-conf/-wg-config cannot be combined with -net=wg,conf=...")
	}
	if (legacyWGConf || legacyWGConfig) && netMode == gvx.NetModeLink {
		return gvx.Config{}, false, "", fmt.Errorf("-wg-conf/-wg-config cannot be used with -net=link")
	}
	wgConfPath := f.wireGuardPath()
	if netSpec.wgConf != "" {
		wgConfPath = netSpec.wgConf
	}
	cpuProfile, err := gvx.ParseCPUProfile(f.cpuProfile)
	if err != nil {
		return gvx.Config{}, false, "", fmt.Errorf("--cpu-profile: %w", err)
	}
	priv := resolvePrivileges(fs, f.privileged, f.netRaw, f.packetWrite, f.allowSUID)
	ctrlPolicy, err := control.ParsePolicy(f.controlPolicy)
	if err != nil {
		return gvx.Config{}, false, "", fmt.Errorf("--control-policy: %w", err)
	}
	rootVolume := strings.TrimSpace(f.rootVolume)
	if flagVisited(fs, "rootfs-volume") && rootVolume == "" {
		return gvx.Config{}, false, "", fmt.Errorf("--rootfs-volume must not be empty")
	}
	var umaskPtr *uint32
	if flagVisited(fs, "umask") || strings.TrimSpace(f.umask) != "" {
		rawUmask := strings.TrimSpace(f.umask)
		if rawUmask == "" {
			return gvx.Config{}, false, "", fmt.Errorf("--umask must not be empty")
		}
		var mask uint32
		if strings.EqualFold(rawUmask, "host") {
			mask = hostProcessUmask()
		} else {
			mask, err = gvx.ParseUmask(rawUmask)
			if err != nil {
				return gvx.Config{}, false, "", fmt.Errorf("--umask: %w", err)
			}
		}
		umaskPtr = &mask
	}

	// The exact value "host" runs the guest as the host user. Any other value,
	// "host:host" included, is a guest user specification.
	guestUser, hostIdentity := strings.TrimSpace(f.user), false
	if guestUser == "host" {
		guestUser, hostIdentity = "", true
	}

	warningsOut := stderr
	stderrOut := stderr
	if f.autoPublish && stderr != nil {
		sw := &syncWriter{w: stderr}
		warningsOut = sw
		stderrOut = sw
	}

	cfg := gvx.Config{
		Platform:               backend,
		AllowUnconfinedSystrap: f.allowUnconfinedSystrap,
		IOUring:                gvx.IOUringConfig{Enabled: f.ioUring},
		Architecture:           arch,
		CPUProfile:             cpuProfile,
		NetworkMode:            netMode,
		NetworkPolicy:          networkPolicy,
		IsolateLAN:             isolateLAN,
		HostDNSServers:         *f.hostDNS,
		DNSStubAddrs:           dnsStubs,
		NetRaw:                 priv.netRaw,
		AllowPacketSocketWrite: priv.packetWrite,
		AllowSUID:              priv.allowSUID,
		PortForwards:           portForwards,
		UnixForwards:           unixForwards,
		PublishAll:             f.publishAll,
		AutoPublishPorts:       f.autoPublish,
		AutoPublishAddr:        strings.TrimSpace(f.autoPublishAddr),
		WireGuardConfigPath:    wgConfPath,
		OCIImage:               strings.TrimSpace(f.image),
		OCICacheDir:            strings.TrimSpace(f.cacheDir),
		VolumeDir:              strings.TrimSpace(f.volumeDir),
		OCIKeepBlobs:           f.keepBlobs,
		RegistryBaseURL:        strings.TrimSpace(f.registryURL),
		PullPolicy:             pullPolicy,
		Warnings:               warningsOut,
		BinaryPath:             strings.TrimSpace(f.bin),
		WorkspacePath:          strings.TrimSpace(f.workspace),
		WorkspaceReadOnly:      f.readOnly,
		Mounts:                 mounts,
		ReadOnlyRoot:           f.readOnlyRoot,
		RootVolume:             rootVolume,
		HostCACerts:            f.hostCACerts,
		AndroidDevices:         f.androidDevices,
		WorkDir:                strings.TrimSpace(f.workDir),
		Envv:                   envv,
		User:                   guestUser,
		HostIdentity:           hostIdentity,
		Umask:                  umaskPtr,
		Hostname:               strings.TrimSpace(f.hostname),
		Name:                   strings.TrimSpace(f.name),
		Resources:              resources,
		Tuning:                 tuned,
		Stdin:                  stdin,
		Stdout:                 stdout,
		Stderr:                 stderrOut,
		TTY:                    f.tty || f.it,
		DisableHostLockdown:    !f.lockdown,
		CheckpointDir:          strings.TrimSpace(f.checkpointDir),
		ControlPolicy:          ctrlPolicy,
		ControlDisable:         append([]string(nil), f.controlDisable...),
		DynamicPorts:           f.dynamicPorts,
		DynamicPortAddrs:       append([]string(nil), f.dynamicPortAddrs...),
		AllowVolumeAttach:      f.allowVolumeAttach,
		AllowBindAttach:        f.allowBindAttach,
	}
	cfg.NetworkBandwidth.TXBPS, cfg.NetworkBandwidth.RXBPS = txBPS, rxBPS
	if err := cfg.NetworkBandwidth.Validate(); err != nil {
		return gvx.Config{}, false, "", err
	}
	if err := control.ValidateDisableList(cfg.ControlDisable); err != nil {
		return gvx.Config{}, false, "", fmt.Errorf("--control-disable: %w", err)
	}
	cfg.Eth0Link = netSpec.eth0
	if err := cfg.Eth0Link.Validate(); err != nil {
		return gvx.Config{}, false, "", err
	}
	if netSpec.captureFile != "" {
		cfg.Eth0Capture = &captureFile{path: netSpec.captureFile}
	}
	return cfg, backend == gvx.PlatformAuto, netSpec.linkSocket, nil
}

type deprecatedFlag struct {
	name        string
	display     string
	replacement string
}

var deprecatedNetFlags = []deprecatedFlag{
	{name: "wg-conf", display: "-wg-conf", replacement: "-net=wg,conf=FILE"},
	{name: "wg-config", display: "-wg-config", replacement: "-net=wg,conf=FILE"},
	{name: "isolate-lan", display: "-isolate-lan", replacement: "-net=nat,isolate-lan"},
	{name: "nat-policy-file", display: "--nat-policy-file", replacement: "-net=nat,policy=FILE"},
	{name: "net-tx-bps", display: "--net-tx-bps", replacement: "-net=nat,tx-bps=N"},
	{name: "net-rx-bps", display: "--net-rx-bps", replacement: "-net=nat,rx-bps=N"},
}

func warnDeprecatedNetFlags(fs *flag.FlagSet, stderr io.Writer) {
	if stderr == nil {
		return
	}
	for _, df := range deprecatedNetFlags {
		if flagVisited(fs, df.name) {
			fmt.Fprintf(stderr, "warning: %s is deprecated and may be removed in a future release; use %s instead\n", df.display, df.replacement)
		}
	}
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}
