//go:build linux

// Copyright 2018 The gVisor Authors.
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

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/google/subcommands"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/runsc/cmd/sandboxsetup"
	"z.gfire.dev/gvx/runsc/cmd/util"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/console"
	"z.gfire.dev/gvx/runsc/container"
	"z.gfire.dev/gvx/runsc/flag"
	"z.gfire.dev/gvx/runsc/gofer/net/egressfilter"
	"z.gfire.dev/gvx/runsc/sandbox"
	"z.gfire.dev/gvx/runsc/specutils"
)

var errNoDefaultInterface = errors.New("no default interface found")

// Do implements subcommands.Command for the "do" command. It sets up a simple
// sandbox and executes the command inside it. See Usage() for more details.
type Do struct {
	root    string
	cwd     string
	erofs   string
	ip      string
	quiet   bool
	overlay bool
	uidMap  idMapSlice
	gidMap  idMapSlice
	volumes volumes
	errOut  io.Writer

	// cached values for FetchSpec().
	spec *specs.Spec
	cid  string
}

// Name implements subcommands.Command.Name.
func (*Do) Name() string {
	return "do"
}

// Synopsis implements subcommands.Command.Synopsis.
func (*Do) Synopsis() string {
	return "Simplistic way to execute a command inside the sandbox. It's to be used for testing only."
}

// Usage implements subcommands.Command.Usage.
func (*Do) Usage() string {
	return `do [flags] <cmd> - runs a command.

This command starts a sandbox with host filesystem mounted inside as readonly,
with a writable tmpfs overlay on top of it. The given command is executed inside
the sandbox. It's to be used to quickly test applications without having to
install or run docker. It doesn't give nearly as many options and it's to be
used for testing only.
`
}

type idMapSlice []specs.LinuxIDMapping

// String implements flag.Value.String.
func (is *idMapSlice) String() string {
	idMappings := make([]string, 0, len(*is))
	for _, m := range *is {
		idMappings = append(idMappings, fmt.Sprintf("%d %d %d", m.ContainerID, m.HostID, m.Size))
	}
	return strings.Join(idMappings, ",")
}

// Get implements flag.Value.Get.
func (is *idMapSlice) Get() any {
	return is
}

// Set implements flag.Value.Set. Set(String()) should be idempotent.
func (is *idMapSlice) Set(s string) error {
	for _, idMap := range strings.Split(s, ",") {
		fs := strings.Fields(idMap)
		if len(fs) != 3 {
			return fmt.Errorf("invalid mapping: %s", idMap)
		}
		cid, err := strconv.ParseUint(fs[0], 10, 32)
		if err != nil {
			return fmt.Errorf("invalid container ID in mapping %q: %w", idMap, err)
		}
		hid, err := strconv.ParseUint(fs[1], 10, 32)
		if err != nil {
			return fmt.Errorf("invalid host ID in mapping %q: %w", idMap, err)
		}
		size, err := strconv.ParseUint(fs[2], 10, 32)
		if err != nil {
			return fmt.Errorf("invalid size in mapping %q: %w", idMap, err)
		}
		m := specs.LinuxIDMapping{
			ContainerID: uint32(cid),
			HostID:      uint32(hid),
			Size:        uint32(size),
		}
		*is = append(*is, m)
	}
	return nil
}

type volumes []string

// Set implements flag.Value.Get.
func (v *volumes) Set(value string) error {
	*v = append(*v, value)
	return nil
}

// Get implements flag.Value.Get.
func (v *volumes) Get() any {
	return v
}

// String implements flag.Value.String.
func (v *volumes) String() string {
	return strings.Join(*v, ",")
}

// SetFlags implements subcommands.Command.SetFlags.
func (c *Do) SetFlags(f *flag.FlagSet) {
	f.StringVar(&c.root, "root", "/", `path to the root directory, defaults to "/"`)
	f.StringVar(&c.cwd, "cwd", ".", "path to the current directory, defaults to the current directory")
	f.StringVar(&c.erofs, "erofs", "", "path to the erofs root image")
	f.StringVar(&c.ip, "ip", "192.168.10.2", "IPv4 address for the sandbox")
	f.BoolVar(&c.quiet, "quiet", false, "suppress runsc messages. Application output is still sent to stdout and stderr")
	f.BoolVar(&c.overlay, "force-overlay", true, "use an overlay. WARNING: disabling gives the command write access to the host")
	f.Var(&c.uidMap, "uid-map", "Add a user id mapping [ContainerID, HostID, Size]")
	f.Var(&c.gidMap, "gid-map", "Add a group id mapping [ContainerID, HostID, Size]")
	f.Var(&c.volumes, "volume", "Add a volume path SRC[:DST]. This option can be used multiple times to add several volumes.")
}

// FetchSpec implements util.SubCommand.FetchSpec.
func (c *Do) FetchSpec(conf *config.Config, f *flag.FlagSet) (string, *specs.Spec, error) {
	if c.spec != nil {
		return c.cid, c.spec, nil
	}

	hostname, err := os.Hostname()
	if err != nil {
		return "", nil, fmt.Errorf("error to retrieve hostname: %v", err)
	}

	// If c.overlay is set, then enable overlay.
	conf.Overlay = false // conf.Overlay is deprecated.
	if c.overlay {
		conf.Overlay2.Set("all:memory")
	} else {
		conf.Overlay2.Set("none")
	}
	absRoot, err := resolvePath(c.root)
	if err != nil {
		return "", nil, fmt.Errorf("error resolving root: %v", err)
	}
	absCwd, err := resolvePath(c.cwd)
	if err != nil {
		return "", nil, fmt.Errorf("error resolving current directory: %v", err)
	}

	c.cid = fmt.Sprintf("runsc-%06d", rand.Int31n(1000000))
	c.spec = &specs.Spec{
		Root: &specs.Root{
			Path: absRoot,
		},
		Process: &specs.Process{
			Cwd:          absCwd,
			Args:         f.Args(),
			Env:          slices.DeleteFunc(os.Environ(), func(env string) bool { return strings.HasPrefix(env, "GOMAXPROCS=") }),
			Capabilities: specutils.AllCapabilities(),
			Terminal:     console.StdioIsPty(),
		},
		Hostname: hostname,
	}
	if c.erofs != "" {
		c.spec.Annotations = map[string]string{
			"dev.gvisor.spec.rootfs.source":  c.erofs,
			"dev.gvisor.spec.rootfs.type":    "erofs",
			"dev.gvisor.spec.rootfs.overlay": "memory",
		}
	}
	for _, v := range c.volumes {
		parts := strings.SplitN(v, ":", 2)
		var src, dst string
		if len(parts) == 2 {
			src, dst = parts[0], parts[1]
		} else {
			src, dst = v, v
		}
		c.spec.Mounts = append(c.spec.Mounts, specs.Mount{
			Type:        "bind",
			Source:      src,
			Destination: dst,
		})
	}
	if c.uidMap != nil || c.gidMap != nil {
		addNamespace(c.spec, specs.LinuxNamespace{Type: specs.UserNamespace})
		c.spec.Linux.UIDMappings = c.uidMap
		c.spec.Linux.GIDMappings = c.gidMap
	}

	return c.cid, c.spec, nil
}

// Execute implements subcommands.Command.Execute.
func (c *Do) Execute(_ context.Context, f *flag.FlagSet, args ...any) subcommands.ExitStatus {
	if len(f.Args()) == 0 {
		f.Usage()
		return subcommands.ExitUsageError
	}

	conf := args[0].(*config.Config)
	waitStatus := args[1].(*unix.WaitStatus)

	if conf.Rootless {
		if err := specutils.MaybeRunAsRoot(); err != nil {
			return util.Errorf("Error executing inside namespace: %v", err)
		}
		// Execution will continue here if no more capabilities are needed...
	}

	cid, spec, err := c.FetchSpec(conf, f)
	if err != nil {
		return util.Errorf("FetchSpec failed: %v", err)
	}

	var checkedPasstBin sandbox.CheckedPasstBinary
	if conf.Network == config.NetworkNone {
		addNamespace(spec, specs.LinuxNamespace{Type: specs.NetworkNamespace})
	} else if conf.Rootless {
		var clean func()
		checkedPasstBin, clean, err = c.setupRootlessNet(conf, spec, "/", sandbox.ResolvePasstBinary)
		if err != nil {
			return util.Errorf("Error setting up rootless network: %v", err)
		}
		defer clean()
	} else {
		switch clean, err := c.setupNet(cid, spec); err {
		case errNoDefaultInterface:
			log.Warningf("Network interface not found, using internal network")
			addNamespace(spec, specs.LinuxNamespace{Type: specs.NetworkNamespace})
			conf.Network = config.NetworkHost

		case nil:
			// Setup successful.
			defer clean()

		default:
			return util.Errorf("Error setting up network: %v", err)
		}
	}

	return startContainerAndWait(spec, conf, cid, checkedPasstBin, waitStatus)
}

func addNamespace(spec *specs.Spec, ns specs.LinuxNamespace) {
	if spec.Linux == nil {
		spec.Linux = &specs.Linux{}
	}
	spec.Linux.Namespaces = append(spec.Linux.Namespaces, ns)
}

const maxResolvConfBytes = 64 << 10

// readResolvConf returns the contents of the regular file at path.
func readResolvConf(path string) (string, error) {
	f, err := specutils.OpenRegularFile(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxResolvConfBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxResolvConfBytes {
		return "", fmt.Errorf("%q is larger than %d bytes", path, maxResolvConfBytes)
	}
	return string(b), nil
}

// mountCovers reports whether a mount at dst replaces target or an ancestor of
// target.
func mountCovers(dst, target string) bool {
	if dst == "" || target == "" {
		return false
	}
	dst = filepath.Clean(dst)
	target = filepath.Clean(target)
	return dst == "/" || dst == target || strings.HasPrefix(target, dst+"/")
}

// mountOverlaps reports whether a mount at dst covers, equals, or lies beneath
// target.
func mountOverlaps(dst, target string) bool {
	return mountCovers(dst, target) || mountCovers(target, dst)
}

func containerRelPath(cleanRoot, path string) (string, bool) {
	rel, err := filepath.Rel(cleanRoot, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return filepath.Join("/", rel), true
}

// mountsOverlapResolvConf reports whether any mount in mounts overlaps
// /etc/resolv.conf, finalTarget, or covers any intermediate symlink hop. It
// also reports true when an earlier mount covers the destination of a later
// mount, or a symlink on the way to it: the gofer installs mounts in order, so
// it resolves the later destination inside the earlier mount's source, where
// symlinks can redirect it to /etc. User mount destinations are checked both
// lexically and after symlink resolution inside root (treating resolution
// errors as overlapping).
func mountsOverlapResolvConf(mounts []specs.Mount, root string, symlinkHops []string, finalTarget string) bool {
	checkDst := func(dst string) bool {
		if mountOverlaps(dst, "/etc/resolv.conf") {
			return true
		}
		if finalTarget != "" && mountOverlaps(dst, finalTarget) {
			return true
		}
		for _, hop := range symlinkHops {
			if mountCovers(dst, hop) {
				return true
			}
		}
		return false
	}
	cleanRoot := filepath.Clean(root)
	// Lexical and resolved destinations of the mounts seen so far.
	var earlier []string
	for _, m := range mounts {
		if m.Destination == "" {
			continue
		}
		resolved, hops, err := sandboxsetup.ResolveSymlinksWithHops(cleanRoot, m.Destination)
		if err != nil {
			return true
		}
		resolvedDst, ok := containerRelPath(cleanRoot, resolved)
		if !ok {
			return true
		}
		dsts := []string{m.Destination, resolvedDst}
		for _, dst := range append(dsts, hops...) {
			for _, e := range earlier {
				if mountCovers(e, dst) {
					return true
				}
			}
		}
		for _, dst := range dsts {
			if checkDst(dst) {
				return true
			}
		}
		earlier = append(earlier, dsts...)
	}
	return false
}

// canFallbackToHost reports whether runsc --rootless do may switch
// conf.Network from NetworkSandbox to NetworkHost when default passt discovery
// or version checking fails. Explicit --network=sandbox, passt, or
// sandbox-only network flags must fail rather than downgrade or leave conf
// invalid.
func canFallbackToHost(conf *config.Config) bool {
	return !conf.IsFlagExplicitlySet("network") &&
		conf.PasstBinary == "" &&
		!conf.UseNetworkProxy() &&
		conf.XDP.Mode == config.XDPModeOff &&
		!conf.PauseExternalNetworking &&
		conf.QDisc != config.QDiscTBF &&
		conf.PCAP == "" &&
		!conf.LogPackets
}

func (c *Do) fallbackToHost(conf *config.Config, err error) error {
	if !canFallbackToHost(conf) {
		return err
	}
	c.notifySecurityWarning("*** Warning: %v; switching to host ***", err)
	conf.Network = config.NetworkHost
	return nil
}

// setupRootlessNet configures rootless sandbox networking on conf and spec. It
// returns the verified passt binary (zero value if passt is not used) and a
// cleanup function that removes any temporary files mounted into spec.
func (c *Do) setupRootlessNet(conf *config.Config, spec *specs.Spec, hostRoot string, resolvePasst func(*config.Config) (string, error)) (sandbox.CheckedPasstBinary, func(), error) {
	if conf.Network != config.NetworkSandbox {
		return sandbox.CheckedPasstBinary{}, func() {}, nil
	}
	passtBin, err := resolvePasst(conf)
	if err != nil {
		return sandbox.CheckedPasstBinary{}, func() {}, c.fallbackToHost(conf, err)
	}
	// Check the version before switching to passt so bare do can still fall
	// back to host networking. The verified result is passed to sandbox.Args.
	checkedPasstBin, err := sandbox.CheckPasstVersion(passtBin)
	if err != nil {
		return sandbox.CheckedPasstBinary{}, func() {}, c.fallbackToHost(conf, err)
	}
	c.notifyInfo("*** Using passt (%s) for rootless sandbox networking ***", passtBin)
	// passt and netgofer give the sandbox its network. The sandbox gets a new,
	// empty network namespace.
	addNamespace(spec, specs.LinuxNamespace{Type: specs.NetworkNamespace})
	// With --erofs, the root is the image, not spec.Root.Path.
	if c.erofs != "" || !isHostRoot(spec.Root.Path, hostRoot) {
		c.notifyInfo("*** Keeping /etc/resolv.conf from the root; it must name a DNS server that the sandbox can reach ***")
		return checkedPasstBin, func() {}, nil
	}
	clean, err := mountPasstResolvConf(spec, hostRoot)
	if err != nil {
		c.notifyInfo("*** Keeping /etc/resolv.conf from the root (%v); it must name a DNS server that the sandbox can reach ***", err)
		return checkedPasstBin, func() {}, nil
	}
	return checkedPasstBin, clean, nil
}

// isHostRoot reports whether path resolves to hostRoot.
func isHostRoot(path, hostRoot string) bool {
	p, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	hr, err := filepath.EvalSymlinks(hostRoot)
	if err != nil || p != hr {
		return false
	}
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	hfi, err := os.Stat(hostRoot)
	return err == nil && os.SameFile(fi, hfi)
}

// systemdResolvedUpstream is the file in which systemd-resolved lists its
// upstream DNS servers. The host /etc/resolv.conf then names only the
// systemd-resolved stub, 127.0.0.53, which the sandbox cannot reach.
const systemdResolvedUpstream = "/run/systemd/resolve/resolv.conf"

// mountPasstResolvConf adds a read-only mount of a filtered copy of root's
// /etc/resolv.conf (see passtResolvConf) to spec. If no nameserver in that
// file is reachable, it uses root's systemdResolvedUpstream file instead, if
// that file has one. It returns an error, and adds no mount, if user mounts
// could redirect the new mount, root has no readable regular file at
// /etc/resolv.conf, or the copy cannot be written.
func mountPasstResolvConf(spec *specs.Spec, root string) (func(), error) {
	resolved, symlinks, err := sandboxsetup.ResolveSymlinksWithHops(root, "/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	resolvedTarget, ok := containerRelPath(filepath.Clean(root), resolved)
	if !ok {
		return nil, fmt.Errorf("%q escapes root %q", resolved, root)
	}
	if mountsOverlapResolvConf(spec.Mounts, root, symlinks, resolvedTarget) {
		return nil, fmt.Errorf("user mounts overlap %q or each other", resolvedTarget)
	}
	contents, err := readResolvConf(resolved)
	if err != nil {
		return nil, err
	}
	filter := passtEgressFilter()
	resolvConf, ok := passtResolvConf(contents, filter)
	if !ok {
		if upstream, err := readResolvConf(filepath.Join(root, systemdResolvedUpstream)); err == nil {
			if upstreamConf, ok := passtResolvConf(upstream, filter); ok {
				resolvConf = upstreamConf
			}
		}
	}

	// Keep the copy in a private directory, so that other host users cannot
	// read it.
	dir, err := os.MkdirTemp("", "runsc-do-resolv-")
	if err != nil {
		return nil, err
	}
	clean := func() {
		if err := os.RemoveAll(dir); err != nil {
			log.Warningf("Failed to remove %q: %v", dir, err)
		}
	}
	path := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(path, []byte(resolvConf), 0644); err != nil {
		clean()
		return nil, err
	}
	// Let non-root users in the sandbox read it, as they can read the host
	// file. os.WriteFile applies the umask, so set the mode explicitly.
	if err := os.Chmod(path, 0644); err != nil {
		clean()
		return nil, err
	}
	spec.Mounts = append(spec.Mounts, specs.Mount{
		Source:      path,
		Destination: "/etc/resolv.conf",
		Type:        "bind",
		Options:     []string{"ro"},
	})
	return clean, nil
}

// passtEgressFilter returns the egress filter that netgofer uses in passt
// mode, or nil if the host interface addresses cannot be read. A nil filter
// allows no address.
func passtEgressFilter() *egressfilter.Filter {
	f, err := egressfilter.New(egressfilter.Options{})
	if err != nil {
		log.Warningf("Failed to read host interface addresses for resolv.conf filtering: %v", err)
		return nil
	}
	return f
}

// passtResolvConf builds /etc/resolv.conf contents for passt mode from
// hostResolvConf. It keeps IPv4 nameservers that are reachable from the
// sandbox (excluding the sandbox eth0 IP and addresses that filter rejects)
// along with search, domain, and options lines, and returns true. When no
// nameserver remains, it returns plain "nameserver 8.8.8.8" without host
// search, domain, or options lines (for example, host options such as trust-ad
// assume a local trusted resolver), and false.
func passtResolvConf(hostResolvConf string, filter *egressfilter.Filter) (string, bool) {
	var nameservers []string
	var searchLines []string
	var optionLines []string
	for line := range strings.SplitSeq(hostResolvConf, "\n") {
		line = strings.TrimRight(line, "\r")
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = line[:idx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		sep := strings.IndexAny(trimmed, " \t")
		if sep < 0 {
			continue
		}
		directive := trimmed[:sep]
		rest := strings.TrimSpace(trimmed[sep+1:])
		if rest == "" {
			continue
		}
		switch directive {
		case "nameserver":
			token := rest
			if end := strings.IndexAny(rest, " \t"); end >= 0 {
				token = rest[:end]
			}
			addr, err := netip.ParseAddr(token)
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if !addr.Is4() || addr.As4() == sandbox.PasstGuestIPv4() || !filter.AllowsAddr(addr) {
				continue
			}
			nameservers = append(nameservers, "nameserver "+addr.String())
		case "search", "domain":
			searchLines = append(searchLines, directive+" "+strings.Join(strings.Fields(rest), " "))
		case "options":
			optionLines = append(optionLines, "options "+strings.Join(strings.Fields(rest), " "))
		}
	}
	if len(nameservers) == 0 {
		return "nameserver 8.8.8.8\n", false
	}
	var b strings.Builder
	for _, ns := range nameservers {
		b.WriteString(ns)
		b.WriteByte('\n')
	}
	for _, s := range searchLines {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	for _, opt := range optionLines {
		b.WriteString(opt)
		b.WriteByte('\n')
	}
	return b.String(), true
}

func (c *Do) writeErr(format string, v ...any) {
	if c.quiet {
		return
	}
	w := c.errOut
	if w == nil {
		w = os.Stderr
	}
	fmt.Fprintf(w, format+"\n", v...)
}

func (c *Do) notifyInfo(format string, v ...any) {
	c.writeErr(format, v...)
	log.Infof(format, v...)
}

func (c *Do) notifySecurityWarning(format string, v ...any) {
	c.writeErr(format, v...)
	log.Warningf("SECURITY: "+format, v...)
}

func resolvePath(path string) (string, error) {
	var err error
	path, err = filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolving %q: %v", path, err)
	}
	path = filepath.Clean(path)
	if err := unix.Access(path, 0); err != nil {
		return "", fmt.Errorf("unable to access %q: %v", path, err)
	}
	return path, nil
}

// setupNet setups up the sandbox network, including the creation of a network
// namespace, and iptable rules to redirect the traffic. Returns a cleanup
// function to tear down the network. Returns errNoDefaultInterface when there
// is no network interface available to setup the network.
func (c *Do) setupNet(cid string, spec *specs.Spec) (func(), error) {
	dev, err := defaultDevice()
	if err != nil {
		return nil, errNoDefaultInterface
	}
	mtu, err := deviceMTU(dev)
	if err != nil {
		return nil, err
	}
	peerIP, err := calculatePeerIP(c.ip)
	if err != nil {
		return nil, err
	}
	veth, peer := deviceNames(cid)

	cmds := []string{
		fmt.Sprintf("ip link add %s mtu %v type veth peer name %s", veth, mtu, peer),

		// Setup device outside the namespace.
		fmt.Sprintf("ip addr add %s/24 dev %s", peerIP, peer),
		fmt.Sprintf("ip link set %s up", peer),

		// Setup device inside the namespace.
		fmt.Sprintf("ip netns add %s", cid),
		fmt.Sprintf("ip link set %s netns %s", veth, cid),
		fmt.Sprintf("ip netns exec %s ip addr add %s/24 dev %s", cid, c.ip, veth),
		fmt.Sprintf("ip netns exec %s ip link set %s up", cid, veth),
		fmt.Sprintf("ip netns exec %s ip link set lo up", cid),
		fmt.Sprintf("ip netns exec %s ip route add default via %s", cid, peerIP),

		// Enable network access.
		"sysctl -w net.ipv4.ip_forward=1",
		fmt.Sprintf("iptables -t nat -A POSTROUTING -s %s -o %s -m comment --comment runsc-%s -j MASQUERADE", c.ip, dev, peer),
		fmt.Sprintf("iptables -A FORWARD -i %s -o %s -j ACCEPT", dev, peer),
		fmt.Sprintf("iptables -A FORWARD -o %s -i %s -j ACCEPT", dev, peer),
	}

	for _, cmd := range cmds {
		log.Debugf("Run %q", cmd)
		args := strings.Split(cmd, " ")
		cmd := exec.Command(args[0], args[1:]...)
		if err := cmd.Run(); err != nil {
			c.cleanupNet(cid, dev, "", "", "")
			return nil, fmt.Errorf("failed to run %q: %v", cmd, err)
		}
	}

	resolvPath, err := makeFile("/etc/resolv.conf", "nameserver 8.8.8.8\n", spec)
	if err != nil {
		c.cleanupNet(cid, dev, "", "", "")
		return nil, err
	}
	hostnamePath, err := makeFile("/etc/hostname", cid+"\n", spec)
	if err != nil {
		c.cleanupNet(cid, dev, resolvPath, "", "")
		return nil, err
	}
	hosts := fmt.Sprintf("127.0.0.1\tlocalhost\n%s\t%s\n", c.ip, cid)
	hostsPath, err := makeFile("/etc/hosts", hosts, spec)
	if err != nil {
		c.cleanupNet(cid, dev, resolvPath, hostnamePath, "")
		return nil, err
	}

	netns := specs.LinuxNamespace{
		Type: specs.NetworkNamespace,
		Path: filepath.Join("/var/run/netns", cid),
	}
	addNamespace(spec, netns)

	return func() { c.cleanupNet(cid, dev, resolvPath, hostnamePath, hostsPath) }, nil
}

// cleanupNet tries to cleanup the network setup in setupNet.
//
// It may be called when setupNet is only partially complete, in which case it
// will cleanup as much as possible, logging warnings for the rest.
//
// Unfortunately none of this can be automatically cleaned up on process exit,
// we must do so explicitly.
func (c *Do) cleanupNet(cid, dev, resolvPath, hostnamePath, hostsPath string) {
	_, peer := deviceNames(cid)

	cmds := []string{
		fmt.Sprintf("ip link delete %s", peer),
		fmt.Sprintf("ip netns delete %s", cid),
		fmt.Sprintf("iptables -t nat -D POSTROUTING -s %s -o %s -m comment --comment runsc-%s -j MASQUERADE", c.ip, dev, peer),
		fmt.Sprintf("iptables -D FORWARD -i %s -o %s -j ACCEPT", dev, peer),
		fmt.Sprintf("iptables -D FORWARD -o %s -i %s -j ACCEPT", dev, peer),
	}

	for _, cmd := range cmds {
		log.Debugf("Run %q", cmd)
		args := strings.Split(cmd, " ")
		c := exec.Command(args[0], args[1:]...)
		if err := c.Run(); err != nil {
			log.Warningf("Failed to run %q: %v", cmd, err)
		}
	}

	tryRemove(resolvPath)
	tryRemove(hostnamePath)
	tryRemove(hostsPath)
}

func deviceNames(cid string) (string, string) {
	// Device name is limited to 15 letters.
	return "ve-" + cid, "vp-" + cid

}

func defaultDevice() (string, error) {
	out, err := exec.Command("ip", "route", "list", "default").CombinedOutput()
	if err != nil {
		return "", err
	}
	parts := strings.Split(string(out), " ")
	if len(parts) < 5 {
		return "", fmt.Errorf("malformed %q output: %q", "ip route list default", string(out))
	}
	return parts[4], nil
}

func deviceMTU(dev string) (int, error) {
	intf, err := net.InterfaceByName(dev)
	if err != nil {
		return 0, err
	}
	return intf.MTU, nil
}

func makeFile(dest, content string, spec *specs.Spec) (string, error) {
	tmpFile, err := os.CreateTemp("", filepath.Base(dest))
	if err != nil {
		return "", err
	}
	if _, err := tmpFile.WriteString(content); err != nil {
		if err := os.Remove(tmpFile.Name()); err != nil {
			log.Warningf("Failed to remove %q: %v", tmpFile.Name(), err)
		}
		return "", err
	}
	spec.Mounts = append(spec.Mounts, specs.Mount{
		Source:      tmpFile.Name(),
		Destination: dest,
		Type:        "bind",
		Options:     []string{"ro"},
	})
	return tmpFile.Name(), nil
}

func tryRemove(path string) {
	if path == "" {
		return
	}

	if err := os.Remove(path); err != nil {
		log.Warningf("Failed to remove %q: %v", path, err)
	}
}

func calculatePeerIP(ip string) (string, error) {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return "", fmt.Errorf("invalid IP format %q", ip)
	}
	n, err := strconv.Atoi(parts[3])
	if err != nil {
		return "", fmt.Errorf("invalid IP format %q: %v", ip, err)
	}
	n++
	if n > 255 {
		n = 1
	}
	return fmt.Sprintf("%s.%s.%s.%d", parts[0], parts[1], parts[2], n), nil
}

func startContainerAndWait(spec *specs.Spec, conf *config.Config, cid string, checkedPasstBin sandbox.CheckedPasstBinary, waitStatus *unix.WaitStatus) subcommands.ExitStatus {
	specutils.LogSpecDebug(spec, conf.OCISeccomp)

	out, err := json.Marshal(spec)
	if err != nil {
		return util.Errorf("Error to marshal spec: %v", err)
	}
	tmpDir, err := os.MkdirTemp("", "runsc-do")
	if err != nil {
		return util.Errorf("Error to create tmp dir: %v", err)
	}
	defer func() {
		specutils.UnmountNullNetNS(tmpDir)
		os.RemoveAll(tmpDir)
	}()

	log.Infof("Changing configuration RootDir to %q", tmpDir)
	conf.RootDir = tmpDir

	cfgPath := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(cfgPath, out, 0755); err != nil {
		return util.Errorf("Error write spec: %v", err)
	}

	containerArgs := container.Args{
		ID:                 cid,
		Spec:               spec,
		BundleDir:          tmpDir,
		Attached:           true,
		CheckedPasstBinary: checkedPasstBin,
	}

	ct, err := container.New(conf, containerArgs)
	if err != nil {
		return util.Errorf("creating container: %v", err)
	}
	defer ct.Destroy()

	if err := ct.Start(conf); err != nil {
		return util.Errorf("starting container: %v", err)
	}

	// Forward signals to init in the container. Thus if we get SIGINT from
	// ^C, the container gracefully exit, and we can clean up.
	//
	// N.B. There is a still a window before this where a signal may kill
	// this process, skipping cleanup.
	stopForwarding := ct.ForwardSignals(0 /* pid */, spec.Process.Terminal /* fgProcess */)
	defer stopForwarding()

	ws, err := ct.Wait()
	if err != nil {
		return util.Errorf("waiting for container: %v", err)
	}

	*waitStatus = ws
	return subcommands.ExitSuccess
}
