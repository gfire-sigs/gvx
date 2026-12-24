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

package sandbox

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/moby/sys/capability"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/urpc"
	"z.gfire.dev/gvx/runsc/boot/sentryapi"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/specutils"
)

// passt mode gives a rootless sandbox outbound IPv4 network access. runsc
// starts passt (https://passt.top) and netgofer. The sentry sends IP packets to
// netgofer, netgofer sends them to passt as Ethernet frames, and passt opens
// host sockets as an unprivileged user. See runsc/gofer/net/passt.go.
//
// The sandbox network configuration is fixed. It uses the same addresses as
// QEMU user networking.
//
// The netgofer egress filter reads host interface addresses once at startup.
// It does not block addresses added to the host later, so the sandbox can
// reach them (including host services bound to the wildcard address).

var (
	// passtGuestAddr is the IPv4 address of the sandbox eth0.
	passtGuestAddr = netip.AddrFrom4([4]byte{10, 0, 2, 15})

	// LINT.IfChange(passt_gateway)
	// passtGateway is the default gateway of the sandbox.
	passtGateway = netip.AddrFrom4([4]byte{10, 0, 2, 2})
	// LINT.ThenChange(../../test/passt/passt_test.go:passt_gateway)

	// passtGuestMAC is the Ethernet address of the sandbox eth0. It matches
	// PasstGuestMAC in runsc/gofer/net/passt.go.
	passtGuestMAC = net.HardwareAddr{0x02, 0x02, 0x02, 0x02, 0x02, 0x02}

	passtEth0Addresses = []netip.Prefix{
		netip.PrefixFrom(passtGuestAddr, passtPrefixLen),
	}

	passtEth0Routes = []sentryapi.Route{
		{
			Destination: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 2, 0}), passtPrefixLen),
		},
	}

	passtDefaultRoute = sentryapi.DefaultRoute{
		Route: sentryapi.Route{
			Destination: netip.PrefixFrom(netip.IPv4Unspecified(), 0),
			Gateway:     passtGateway,
		},
		Name: defaultPrimaryInterfaceName,
	}

	passtIPv4LoopbackAddresses = []netip.Prefix{
		netip.PrefixFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 8),
	}

	passtIPv4LoopbackRoutes = []sentryapi.Route{
		{
			Destination: netip.PrefixFrom(netip.AddrFrom4([4]byte{127, 0, 0, 0}), 8),
		},
	}

	// passtStartTimeout bounds how long runsc waits for passt to initialize and
	// daemonize.
	passtStartTimeout = 30 * time.Second

	// passtVersionTimeout bounds how long runsc waits for "passt --version".
	passtVersionTimeout = 5 * time.Second

	// passtTestEnv is empty in production and overridden in unit tests that
	// execute the test binary as a fake passt process.
	passtTestEnv []string
)

const (
	// passtPrefixLen is the prefix length of the sandbox eth0 subnet.
	passtPrefixLen = 24

	// passtMTU is the MTU of the sandbox eth0. It matches passt's default MTU
	// (65520) so Netstack does not fragment outbound IPv4 datagrams, which passt
	// drops.
	passtMTU = 65520

	// LINT.IfChange(passt_mac)
	// passtMAC is the MAC address of passt. It matches PasstMAC in
	// runsc/gofer/net/passt.go, which netgofer sets as the destination MAC
	// address on Ethernet frames sent to passt.
	passtMAC = "02:02:02:02:02:03"
	// LINT.ThenChange(../../test/passt/passt_test.go:passt_mac)

	// maxPasstOutputBytes bounds diagnostic output captured from passt.
	maxPasstOutputBytes = 64 << 10

	// maxPasstVersionBytes bounds the output captured from "passt --version".
	maxPasstVersionBytes = 1 << 10

	// passtRequirement starts the error messages for a missing or old passt.
	passtRequirement = "rootless sandbox networking requires passt (https://passt.top) " + config.MinPasstRelease + " or newer"
)

// PasstGuestIPv4 returns the fixed IPv4 address assigned to eth0 in passt mode.
func PasstGuestIPv4() [4]byte {
	return passtGuestAddr.As4()
}

// CheckedPasstBinary is a passt binary path whose version was verified by
// CheckPasstVersion, and the identity of the file it named at that time.
type CheckedPasstBinary struct {
	path string
	file passtFileID
}

// passtFileID identifies the file that a passt path named.
type passtFileID struct {
	dev, ino     uint64
	size         int64
	mtime, ctime unix.Timespec
}

func statPasstFile(path string) (passtFileID, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return passtFileID{}, err
	}
	return passtFileID{dev: st.Dev, ino: st.Ino, size: st.Size, mtime: st.Mtim, ctime: st.Ctim}, nil
}

// Path returns the verified passt binary path, or "" for the zero value.
func (b CheckedPasstBinary) Path() string {
	return b.path
}

// verified reports whether path still names the file whose version was
// checked. A package upgrade or rollback can replace the file at the same path.
func (b CheckedPasstBinary) verified(path string) bool {
	if b.path == "" || b.path != path {
		return false
	}
	file, err := statPasstFile(path)
	return err == nil && file == b.file
}

// ResolvePasstBinary returns the passt binary for a new sandbox, or "" if the
// sandbox does not use passt mode.
//
// passt mode applies to --network=sandbox in rootless mode: with --rootless,
// or for a non-root user without CAP_SYS_ADMIN. A non-root user with
// CAP_SYS_ADMIN keeps namespace networking. In rootless mode,
// ResolvePasstBinary returns an error if passt mode cannot apply, because the
// sandbox would have no usable network.
func ResolvePasstBinary(conf *config.Config) (string, error) {
	return resolvePasstBinary(conf, unix.Geteuid(), func() bool {
		return specutils.HasCapabilities(capability.CAP_SYS_ADMIN)
	}, config.DefaultPasstBinary)
}

func resolvePasstBinary(conf *config.Config, euid int, hasSysAdmin func() bool, defaultBinary string) (string, error) {
	if conf.Network != config.NetworkSandbox {
		return "", nil
	}
	if !conf.Rootless && (euid == 0 || hasSysAdmin()) {
		return "", nil
	}
	if conflictsWithPasst(conf) {
		return "", fmt.Errorf("rootless sandbox networking requires passt (https://passt.top), which cannot be combined with --netgofer, --network-proxy-path, or XDP: remove those flags, or use --network=none or --network=host")
	}
	if conf.PasstBinary != "" {
		if !isExecutableFile(conf.PasstBinary) {
			return "", fmt.Errorf("rootless sandbox networking requires passt (https://passt.top): --passt-binary %q is not an executable file", conf.PasstBinary)
		}
		return conf.PasstBinary, nil
	}
	if isExecutableFile(defaultBinary) {
		return defaultBinary, nil
	}
	return "", fmt.Errorf("%s: install it at %s, or set --passt-binary, or use --network=none or --network=host", passtRequirement, defaultBinary)
}

// parsePasstRelease extracts the version token and YYYY_MM_DD release date
// from "passt --version" output (for example "2024_07_26.57a21d2",
// "0.0~git20240726.57a21d2-1", or "2024.07.26").
func parsePasstRelease(out []byte) (version, date string) {
	for _, line := range strings.Split(string(out), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "passt" {
			version = fields[1]
			break
		}
	}
	return version, passtReleaseDate(version)
}

// passtReleaseDateRE matches the YYYY_MM_DD, YYYY.MM.DD, or YYYYMMDD release
// date in a passt version token.
var passtReleaseDateRE = regexp.MustCompile(`(?:^|\D)(20\d\d)[._]?(\d\d)[._]?(\d\d)(?:\D|$)`)

func passtReleaseDate(version string) string {
	m := passtReleaseDateRE.FindStringSubmatch(version)
	if m == nil {
		return ""
	}
	date := m[1] + "_" + m[2] + "_" + m[3]
	if _, err := time.Parse("2006_01_02", date); err != nil {
		return ""
	}
	return date
}

type passtVersionResult struct {
	stdout []byte
	stderr []byte
	runErr error
}

// CheckPasstVersion verifies that passtBinary reports at least
// config.MinPasstRelease.
func CheckPasstVersion(passtBinary string) (CheckedPasstBinary, error) {
	if err := SetCloExeOnAllFDs(); err != nil {
		return CheckedPasstBinary{}, fmt.Errorf("setting CLOEXEC on all FDs: %w", err)
	}
	file, err := statPasstFile(passtBinary)
	if err != nil {
		return CheckedPasstBinary{}, fmt.Errorf("%s: stat %q: %w", passtRequirement, passtBinary, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), passtVersionTimeout)
	defer cancel()

	res, err := runPasstVersionSocket(ctx, passtBinary)
	if err != nil {
		return CheckedPasstBinary{}, err
	}
	if res.runErr == nil && len(res.stdout) == 0 {
		// Some passt releases (such as Debian 13's package) call _exit() after
		// printing --version without flushing stdout. On a socket stdout is
		// fully buffered and dropped; a private PTY makes stdout line-buffered.
		ptyRes, ptyErr := runPasstVersionPTY(ctx, passtBinary)
		if ptyErr != nil {
			return CheckedPasstBinary{}, fmt.Errorf("%s: %q --version produced no output on stdout (stderr: %q), and retrying with a PTY failed: %w", passtRequirement, passtBinary, res.stderr, ptyErr)
		}
		res = ptyRes
	}
	if res.runErr != nil {
		combined := combinePasstOutput(res.stdout, res.stderr)
		if ctx.Err() != nil {
			return CheckedPasstBinary{}, fmt.Errorf("%s: %q --version timed out after %v: %w, output: %q", passtRequirement, passtBinary, passtVersionTimeout, res.runErr, combined)
		}
		return CheckedPasstBinary{}, fmt.Errorf("%s: %q --version failed: %w, output: %q", passtRequirement, passtBinary, res.runErr, combined)
	}

	version, date := parsePasstRelease(res.stdout)
	if date == "" {
		return CheckedPasstBinary{}, fmt.Errorf("%s: cannot read the release date from the output of %q --version: %q: build passt from a release with \"make VERSION=<release name>\", install a passt package, or use --network=none or --network=host", passtRequirement, passtBinary, combinePasstOutput(res.stdout, res.stderr))
	}
	if date < config.MinPasstRelease {
		return CheckedPasstBinary{}, fmt.Errorf("%s: %q --version reports %q: upgrade passt, or use --network=none or --network=host", passtRequirement, passtBinary, version)
	}
	// If the file changed during the probe, the probe may have run another
	// file. Return the zero value so that createSandboxProcess checks again.
	if after, err := statPasstFile(passtBinary); err != nil || after != file {
		return CheckedPasstBinary{}, nil
	}
	return CheckedPasstBinary{path: passtBinary, file: file}, nil
}

func combinePasstOutput(stdout, stderr []byte) []byte {
	if len(stdout) == 0 {
		return stderr
	}
	if len(stderr) == 0 || len(stdout) >= maxPasstVersionBytes {
		return stdout
	}
	rem := maxPasstVersionBytes - len(stdout)
	if len(stderr) > rem {
		stderr = stderr[:rem]
	}
	out := make([]byte, 0, len(stdout)+len(stderr))
	out = append(out, stdout...)
	out = append(out, stderr...)
	return out
}

func runPasstVersionSocket(ctx context.Context, passtBinary string) (passtVersionResult, error) {
	// Capture output over Unix stream sockets rather than pipes: passt's
	// SELinux policy permits inherited Unix stream sockets (as for --fd), not
	// pipes.
	outFDs, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return passtVersionResult{}, fmt.Errorf("creating passt version stdout socket pair: %w", err)
	}
	errFDs, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(outFDs[0])
		_ = unix.Close(outFDs[1])
		return passtVersionResult{}, fmt.Errorf("creating passt version stderr socket pair: %w", err)
	}
	outW := os.NewFile(uintptr(outFDs[1]), "passt-version-out-w")
	errW := os.NewFile(uintptr(errFDs[1]), "passt-version-err-w")

	cmd := passtCommand(ctx, passtBinary, "--version")
	cmd.Stdout = outW
	cmd.Stderr = errW
	runErr := cmd.Run()
	_ = outW.Close()
	_ = errW.Close()
	return passtVersionResult{
		stdout: readNonblocking(outFDs[0], maxPasstVersionBytes),
		stderr: readNonblocking(errFDs[0], maxPasstVersionBytes),
		runErr: runErr,
	}, nil
}

func openPrivatePTY() (int, *os.File, error) {
	mfd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, nil, fmt.Errorf("opening /dev/ptmx: %w", err)
	}
	if err := unix.IoctlSetPointerInt(mfd, unix.TIOCSPTLCK, 0); err != nil {
		_ = unix.Close(mfd)
		return -1, nil, fmt.Errorf("unlocking PTY: %w", err)
	}
	// O_NONBLOCK on the write-only replica prevents a full PTY buffer from
	// blocking a child writing excess output.
	sfd, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(mfd), unix.TIOCGPTPEER, unix.O_WRONLY|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK)
	if errno != 0 {
		_ = unix.Close(mfd)
		return -1, nil, fmt.Errorf("opening PTY replica: %w", errno)
	}
	// Block other local processes (such as tty-group processes on devpts
	// mode=620 hosts) from opening /dev/pts/N and injecting output.
	_, _, _ = unix.Syscall(unix.SYS_IOCTL, sfd, unix.TIOCEXCL, 0)
	_ = unix.Fchmod(int(sfd), 0)
	if termios, err := unix.IoctlGetTermios(mfd, unix.TCGETS); err == nil {
		termios.Oflag &^= unix.OPOST
		_ = unix.IoctlSetTermios(mfd, unix.TCSETS, termios)
	}
	return mfd, os.NewFile(sfd, "passt-version-pty-replica"), nil
}

func runPasstVersionPTY(ctx context.Context, passtBinary string) (passtVersionResult, error) {
	masterFD, replica, err := openPrivatePTY()
	if err != nil {
		return passtVersionResult{}, err
	}
	errFDs, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(masterFD)
		_ = replica.Close()
		return passtVersionResult{}, fmt.Errorf("creating passt version stderr socket pair: %w", err)
	}
	errW := os.NewFile(uintptr(errFDs[1]), "passt-version-err-w")

	cmd := passtCommand(ctx, passtBinary, "--version")
	cmd.Stdout = replica
	cmd.Stderr = errW
	runErr := cmd.Run()
	_ = replica.Close()
	_ = errW.Close()
	return passtVersionResult{
		stdout: readNonblocking(masterFD, maxPasstVersionBytes),
		stderr: readNonblocking(errFDs[0], maxPasstVersionBytes),
		runErr: runErr,
	}, nil
}

func passtCommand(ctx context.Context, passtBinary string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, passtBinary, args...)
	// Set argv[0] to "passt" so the binary always runs in passt mode even if
	// passtBinary is a link whose basename contains "pasta". passt locates its
	// .avx2 build via /proc/self/exe, not argv[0].
	cmd.Args[0] = "passt"
	cmd.Dir = "/"
	cmd.Env = append([]string{}, passtTestEnv...)
	cmd.SysProcAttr = &unix.SysProcAttr{
		Setsid: true,
	}
	return cmd
}

func conflictsWithPasst(conf *config.Config) bool {
	return conf.UseNetworkProxy() || conf.XDP.Mode != config.XDPModeOff
}

// isExecutableFile reports whether path is a regular file that the caller can
// execute.
func isExecutableFile(path string) bool {
	var st unix.Stat_t
	return unix.Stat(path, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && unix.Access(path, unix.X_OK) == nil
}

// sandboxNetworkNamespace returns the network namespace to configure on the
// sandbox process, or (_, false) when the sandbox uses the host network
// namespace.
//
// In passt mode, the sandbox gets a new empty network namespace, and host
// traffic leaves from the network namespace of runsc. A network namespace path
// in the spec is an error: the caller expects the container traffic to stay in
// that namespace.
func sandboxNetworkNamespace(conf *config.Config, spec *specs.Spec, usePasst bool) (specs.LinuxNamespace, bool, error) {
	ns, ok := specutils.GetNS(specs.NetworkNamespace, spec)
	if conf.Network == config.NetworkHost {
		// Join the spec network namespace if there is one, otherwise stay in
		// the host network namespace.
		return ns, ok, nil
	}
	if usePasst {
		if ok && ns.Path != "" {
			return specs.LinuxNamespace{}, false, fmt.Errorf("passt mode cannot use network namespace %q from the OCI spec: remove it from the spec, or use --network=none or --network=host", ns.Path)
		}
		return specs.LinuxNamespace{Type: specs.NetworkNamespace}, true, nil
	}
	if ok && conf.Network != config.NetworkNone {
		return ns, true, nil
	}
	return specs.LinuxNamespace{Type: specs.NetworkNamespace}, true, nil
}

// passtLinksAndRoutes returns the sandbox network configuration for passt
// mode: a loopback link and an eth0 proxy link backed by udsFile.
func passtLinksAndRoutes(conf *config.Config, disableIPv6, isRestore bool, udsFile *os.File) sentryapi.CreateLinksAndRoutesArgs {
	lo := sentryapi.DefaultLoopbackLink
	lo.GVisorGRO = conf.GVisorGRO
	if disableIPv6 {
		lo.Addresses = passtIPv4LoopbackAddresses
		lo.Routes = passtIPv4LoopbackRoutes
	}

	// Disable software GSO and GRO on eth0: at MTU 65520, Netstack already sends
	// full-MSS segments up to passt's advertised MSS without runt splits or
	// sub-MSS Nagle stalls, and the single-packet Readv UDS dispatcher does not
	// coalesce inbound GRO packets.
	eth0 := sentryapi.FDBasedLink{
		Name:                 defaultPrimaryInterfaceName,
		MTU:                  passtMTU,
		LinkAddress:          passtGuestMAC,
		Addresses:            passtEth0Addresses,
		Routes:               passtEth0Routes,
		TXChecksumOffload:    conf.TXChecksumOffload,
		RXChecksumOffload:    conf.RXChecksumOffload,
		NumChannels:          conf.NumNetworkChannels,
		ProcessorsPerChannel: conf.NetworkProcessorsPerChannel,
		QDisc:                conf.QDisc,
		TBFRate:              conf.TBFRate,
		TBFBurst:             uint32(conf.TBFBurst),
	}
	configureProxyLink(&eth0)

	return sentryapi.CreateLinksAndRoutesArgs{
		LoopbackLinks:           []sentryapi.LoopbackLink{lo},
		FDBasedLinks:            []sentryapi.FDBasedLink{eth0},
		Defaultv4Gateway:        passtDefaultRoute,
		LogPackets:              conf.LogPackets,
		PauseExternalNetworking: conf.PauseExternalNetworking,
		AllowConnectedOnSave:    conf.AllowConnectedOnSave,
		IsRestore:               isRestore,
		FilePayload:             urpc.FilePayload{Files: []*os.File{udsFile}},
	}
}

// setupPasstNetwork starts passt and netgofer, then sends the passt network
// arguments to the sentry.
//
// Start the proxy before calling the sentry: SetNetworkArgs retains a dup of
// every socket it receives without closing earlier ones, so a failed proxy
// start before retry would leak sockets in the sentry.
func (s *Sandbox) setupPasstNetwork(conn *urpc.Client, pid int, spec *specs.Spec, conf *config.Config, disableIPv6 bool, isRestore bool, udsHost, udsSandbox *os.File) error {
	args := passtLinksAndRoutes(conf, disableIPv6, isRestore, udsSandbox)
	if conf.PCAP != "" {
		pcap, err := specutils.OpenAndTruncateRegularFile(conf.PCAP, 0600)
		if err != nil {
			return fmt.Errorf("opening PCAP file %q: %w", conf.PCAP, err)
		}
		defer pcap.Close()
		args.PCAP = true
		args.FilePayload.Files = append(args.FilePayload.Files, pcap)
	}
	if conf.ReproduceNAT || conf.ReproduceNftables {
		log.Warningf("Ignoring --reproduce-nat and --reproduce-nftables in passt mode")
	}

	if err := s.startProxy(conf, spec, udsHost, pid, passtMTU); err != nil {
		return fmt.Errorf("starting proxy: %w", err)
	}
	log.Debugf("Setting up passt network, config: %+v", args)
	if err := conn.Call(sentryapi.ContMgrSetNetworkArgs, &args, nil); err != nil {
		s.stopNetgofer()
		return fmt.Errorf("creating links and routes: %w", err)
	}
	return nil
}

// passtArgs returns the passt command line arguments. fd is the passt end of
// the connected socket to netgofer.
func passtArgs(fd int) []string {
	return []string{
		"--fd", strconv.Itoa(fd),
		"--one-off",
		"--ipv4-only",
		"--address", passtGuestAddr.String(),
		"--netmask", strconv.Itoa(passtPrefixLen),
		"--gateway", passtGateway.String(),
		"--mac-addr", passtMAC,
		// Do not map the gateway address to host loopback so the sandbox cannot
		// reach services bound only to host loopback.
		"--no-map-gw",
		"--tcp-ports", "none",
		"--udp-ports", "none",
		"--no-dhcp",
		"--no-dhcp-dns",
		"--no-dhcp-search",
		// Do not read the host /etc/resolv.conf: the sandbox gets no DNS
		// information from passt.
		"--dns", "none",
		"--search", "none",
		"--quiet",
	}
}

// readNonblocking drains up to maxBytes available on fd and closes fd.
func readNonblocking(fd int, maxBytes int) []byte {
	defer unix.Close(fd)
	_ = unix.SetNonblock(fd, true)

	var out []byte
	var buf [4096]byte
	for len(out) < maxBytes {
		rem := maxBytes - len(out)
		chunk := buf[:]
		if rem < len(chunk) {
			chunk = chunk[:rem]
		}
		n, err := unix.Read(fd, chunk)
		if n > 0 {
			out = append(out, chunk[:n]...)
		}
		if err == unix.EINTR {
			continue
		}
		if n == 0 || err != nil {
			break
		}
	}
	return out
}

// startPasst starts passt with one end of a new connected SOCK_STREAM socket
// pair and returns the other end for netgofer. If cloneIntoCgroupFD is
// non-nil, startPasst clones passt directly into that cgroup. The caller must
// set CLOEXEC on its other FDs first (see SetCloExeOnAllFDs).
//
// Without --foreground, passt initializes, forks a daemon, and exits the
// parent process. startPasst therefore waits until passt is ready and reports
// any setup error. runsc does not track the daemon PID because the daemon
// exits when netgofer closes the shared socket.
func startPasst(passtBinary string, cloneIntoCgroupFD *os.File) (*os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("creating passt socket pair: %w", err)
	}
	for _, fd := range fds {
		setUDSBufSizes(fd)
	}
	passtEnd := os.NewFile(uintptr(fds[0]), "passt")
	defer passtEnd.Close()
	netgoferEnd := os.NewFile(uintptr(fds[1]), "passt-netgofer")

	// Use a Unix stream socket instead of a pipe for passt's SELinux policy.
	outFDs, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		_ = netgoferEnd.Close()
		return nil, fmt.Errorf("creating passt output socket pair: %w", err)
	}
	outW := os.NewFile(uintptr(outFDs[1]), "passt-output-w")

	ctx, cancel := context.WithTimeout(context.Background(), passtStartTimeout)
	defer cancel()
	cmd := passtCommand(ctx, passtBinary, passtArgs(3)...)
	cmd.ExtraFiles = []*os.File{passtEnd}
	cmd.Stdout = outW
	cmd.Stderr = outW
	if cloneIntoCgroupFD != nil {
		cmd.SysProcAttr.UseCgroupFD = true
		cmd.SysProcAttr.CgroupFD = int(cloneIntoCgroupFD.Fd())
	}

	log.Infof("Starting passt: %s %v", cmd.Path, cmd.Args)
	if err := cmd.Start(); err != nil {
		_ = outW.Close()
		_ = unix.Close(outFDs[0])
		_ = netgoferEnd.Close()
		return nil, fmt.Errorf("running %q: %w", passtBinary, err)
	}
	_ = outW.Close()

	// On timeout, the context kills the passt process. Wait does not wait for
	// the output socket to close: cmd.Stdout is an *os.File, and the daemon may
	// keep it open.
	waitErr := cmd.Wait()
	out := readNonblocking(outFDs[0], maxPasstOutputBytes)
	if waitErr != nil {
		_ = netgoferEnd.Close()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%q timed out after %v: %w, output: %q", passtBinary, passtStartTimeout, waitErr, out)
		}
		return nil, fmt.Errorf("%q failed: %w, output: %q", passtBinary, waitErr, out)
	}
	if len(out) > 0 {
		log.Infof("passt output: %s", out)
	}
	return netgoferEnd, nil
}
