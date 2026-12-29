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

package gvx

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"weak"

	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/netbackend/cable"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netfilter"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// initKernelRootNetworkNamespace wraps the Sandbox network stack in a Sentry
// root network namespace and returns a cleanup callback for the netfilter log.
func (s *Sandbox) initKernelRootNetworkNamespace(k *kernel.Kernel, creds *auth.Credentials) (*inet.Namespace, func()) {
	if s.netStack == nil {
		return nil, func() {}
	}
	inetStack := netstack.NewStack(s.netStack, k.UniqueID())
	// The root network namespace is the network namespace of the container,
	// where Docker and containerd set ip_unprivileged_port_start to 0. A
	// namespace that the guest creates starts at 1024, as on Linux.
	inetStack.SetUnprivilegedPortStart(0)
	// Linux logs the LOG target of iptables only in the initial network
	// namespace, which is the root namespace of the guest.
	netfilter.SetStackLog(inetStack.Stack, kernelLogFunc(k))
	cleanup := func() {
		netfilter.SetStackLog(inetStack.Stack, nil)
	}
	inetStack.InitConntrackLimit(nil)
	rootNetNS := inet.NewRootNamespace(inetStack, newGuestNetnsCreator(k, s.stackOptions()), creds.UserNamespace)
	return rootNetNS, cleanup
}

// populateDefaultEtcFiles creates default /etc/passwd, /etc/group, /etc/hosts,
// and /etc/resolv.conf files when the guest rootfs does not already provide them.
func populateDefaultEtcFiles(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, resolvConf string) error {
	if resolvConf == "" {
		resolvConf = "nameserver " + netbackend.HostDNSIPv4 + "\n"
	}
	for _, f := range []struct {
		path string
		data string
	}{
		{"/etc/passwd", "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n"},
		{"/etc/group", "root:x:0:root\nnogroup:x:65534:\n"},
		{"/etc/hosts", "127.0.0.1\tlocalhost\n::1\tlocalhost\n" + netbackend.HostGatewayIPv4 + "\thost.docker.internal\n" + netbackend.DefaultGuestIPv4 + "\tgvx\n"},
		{"/etc/resolv.conf", resolvConf},
	} {
		if err := ensureGuestFileIfAbsent(sctx, vfsObj, creds, root, f.path, []byte(f.data), 0o644); err != nil {
			return fmt.Errorf("gvx: create guest file %s: %w", f.path, err)
		}
	}
	return nil
}

// initNATStack initializes the L4 NAT network stack and pre-binds any
// configured host port forwarders and extra packet-link NICs before lockdown.
func (s *Sandbox) initNATStack(forRestore bool) error {
	customNATRelays := s.cfg.StreamInterceptor != nil || s.cfg.LookupHost != nil
	if !customNATRelays && (s.controlListener() != nil || s.cfg.NetworkBandwidth != (netbackend.BandwidthRates{})) {
		s.bandwidth = netbackend.NewBandwidthShaper(s.cfg.NetworkBandwidth)
	}
	ln := s.controlListener()
	var controlAddr netip.AddrPort
	if ln != nil {
		addr := ln.Addr()
		switch addr.Network() {
		case "tcp", "tcp4", "tcp6":
			var err error
			controlAddr, err = netip.ParseAddrPort(addr.String())
			if err != nil {
				return fmt.Errorf("%w: NAT control listener address %q: %w", ErrInvalidConfig, addr, err)
			}
		}
	}
	if !customNATRelays && (s.cfg.compiledNATPolicy != nil || ln != nil) {
		s.natPolicy = netbackend.NewNATPolicy(s.cfg.compiledNATPolicy, controlAddr)
		controlAddr = netip.AddrPort{}
	}
	if err := s.initPortForwarder(); err != nil {
		return err
	}
	// A start that fails for a port must not replace an earlier capture, so the
	// cable comes after the ports.
	if ln != nil || s.cfg.Eth0Link != (Eth0Link{}) || s.cfg.Eth0Capture != nil {
		var err error
		if s.cable, err = cable.New(s.cfg.Eth0Link, s.cfg.Eth0Capture, func(reason error) {
			if s.cfg.Warnings != nil {
				_, _ = fmt.Fprintf(s.cfg.Warnings, "gvx: warning: the capture of eth0 of sandbox %q ends: %v\n", s.cfg.Name, reason)
			}
		}); err != nil {
			return err
		}
	}
	natCfg := netbackend.NATConfig{
		Cable:             s.cable,
		IsolateLAN:        s.cfg.IsolateLAN,
		IsolateLANAllow:   s.cfg.IsolateLANAllow,
		DNSServers:        s.cfg.HostDNSServers,
		DNSStubAddrs:      s.cfg.DNSStubAddrs,
		LookupHost:        s.cfg.LookupHost,
		StreamInterceptor: s.cfg.StreamInterceptor,
		TCPEgressFilter:   s.cfg.TCPEgressFilter,
		TCPEgressReset:    s.cfg.TCPEgressReset,
		UDPEgressFilter:   s.cfg.UDPEgressFilter,
		Stack:             s.stackOptions(),
		Tuning:            s.cfg.Tuning,
		Bandwidth:         s.bandwidth,
		Policy:            s.natPolicy,
		ControlTCPAddr:    controlAddr,
	}
	if !s.cfg.DisableHostLockdown {
		natCfg.DialContext = hostlockdown.DialContext
	}
	st, fwd, err := netbackend.NewNATStack(natCfg)
	if err != nil {
		return err
	}
	s.netStack = st
	s.natForwarder = fwd
	s.guestResolvConf = fwd.GuestResolvConf()
	return s.initExtraLinks(forRestore)
}

// initExtraLinks transfers ownership of every Config.ExtraLinks[i].Conn to
// netbackend, attaches each NIC on fresh boots, and leaves tuned links ready
// for attachment before restored.Restore on checkpoint restores.
func (s *Sandbox) initExtraLinks(forRestore bool) error {
	for _, ln := range s.cfg.ExtraLinks {
		s.extraLinkConnsTransferred++
		pl, err := netbackend.NewExtraPacketLink(netbackend.ExtraPacketLinkConfig{
			Name:   ln.Name,
			Conn:   ln.Conn,
			MTU:    ln.MTU,
			Tuning: s.cfg.Tuning,
		})
		if err != nil {
			return err
		}
		s.extraLinks = append(s.extraLinks, pl)
		if forRestore {
			continue
		}
		if _, err := pl.AttachExtraNIC(s.netStack, nil, nil); err != nil {
			return err
		}
		if err := pl.StartLoops(); err != nil {
			return err
		}
	}
	return nil
}

// initPortForwarder pre-binds host listeners for all configured port forwards
// and enables dynamic loopback publishing when Config.AutoPublishPorts is set.
func (s *Sandbox) initPortForwarder() error {
	s.forwards = s.effectivePortForwards()
	nat := s.cfg.NetworkMode == NetModeNAT
	if len(s.forwards) == 0 && (!nat || !s.cfg.AutoPublishPorts) && !s.cfg.DynamicPorts && len(s.cfg.DynamicPortAddrs) == 0 && s.controlListener() == nil {
		return nil
	}
	pf := netbackend.NewPortForwarder(s.cfg.Tuning)
	pf.SetBandwidthShaper(s.bandwidth)
	pf.SetNATPolicy(s.natPolicy)
	pf.SetGuestTCPDialer(&s.guestTCP)
	pf.SetGuestUnixDialer(s.dialGuestUnix)
	if !s.cfg.DisableHostLockdown {
		pf.SetAccept(hostlockdown.AcceptListener)
	}
	if len(s.forwards) > 0 {
		rules := make([]netbackend.PortForwardRule, 0, len(s.forwards))
		for _, pfSpec := range s.forwards {
			rule, err := buildPortForwardRule(pfSpec)
			if err != nil {
				_ = pf.Close()
				return err
			}
			rules = append(rules, rule)
		}
		if err := pf.PreBind(rules); err != nil {
			_ = pf.Close()
			return err
		}
	}
	if nat && s.cfg.AutoPublishPorts {
		autoBindIP := s.cfg.AutoPublishAddr
		if autoBindIP == "" {
			autoBindIP = "127.0.0.1"
		}
		dynOpts := netbackend.DynamicForwardOptions{
			BindIP:       autoBindIP,
			MaxPorts:     s.cfg.Tuning.Int(tuning.ForwardMaxDynamicPorts),
			PollInterval: s.cfg.Tuning.Duration(tuning.ForwardDynamicPollInterval),
		}
		if !s.cfg.DisableHostLockdown {
			dynOpts.ListenTCP = hostlockdown.ListenAllowed
			dynOpts.ListenUDP = hostlockdown.ListenPacketAllowed
		}
		w := s.cfg.Warnings
		dynOpts.OnPublish = func(rule netbackend.PortForwardRule, added bool) {
			action := "add"
			if !added {
				action = "remove"
			}
			s.emitEvent("port", action, map[string]string{
				"source":     netbackend.PortSourceAuto,
				"proto":      rule.Proto,
				"host_ip":    rule.HostIP,
				"host_port":  strconv.Itoa(int(rule.HostPort)),
				"guest_port": strconv.Itoa(int(rule.GuestPort)),
			})
			if w != nil {
				host := net.JoinHostPort(rule.HostIP, strconv.Itoa(int(rule.HostPort)))
				if added {
					_, _ = fmt.Fprintf(w, "gvx: auto-published %s -> %d/%s\n", host, rule.GuestPort, rule.Proto)
				} else {
					_, _ = fmt.Fprintf(w, "gvx: unpublished %s -> %d/%s\n", host, rule.GuestPort, rule.Proto)
				}
			}
		}
		dynOpts.OnBindError = func(proto string, port uint16, err error) {
			s.emitEvent("port", "bind_failed", map[string]string{
				"source":     netbackend.PortSourceAuto,
				"proto":      proto,
				"host_ip":    autoBindIP,
				"host_port":  strconv.Itoa(int(port)),
				"guest_port": strconv.Itoa(int(port)),
				"error":      err.Error(),
			})
			if w != nil {
				host := net.JoinHostPort(autoBindIP, strconv.Itoa(int(port)))
				_, _ = fmt.Fprintf(w, "gvx: warning: could not auto-publish %s/%s: %v\n", host, proto, err)
			}
		}
		pf.EnableDynamicLoopback(dynOpts)
	}
	s.portForwarder = pf
	return nil
}

func cutHomePrefix(socket string) (string, bool) {
	if rest, ok := strings.CutPrefix(socket, "~/"); ok {
		return rest, true
	}
	if os.PathSeparator == '\\' {
		if rest, ok := strings.CutPrefix(socket, `~\`); ok {
			return rest, true
		}
	}
	return "", false
}

// resolvePublishedHostSocketWith resolves leading ~/ (and ~\ on Windows) and
// relative paths for a published host Unix socket. When allowHostLookup is
// false (after host lockdown), it uses only pre-captured workDir and homeDir
// without calling os.Getwd or os.UserHomeDir.
func resolvePublishedHostSocketWith(socket, workDir, homeDir string, allowHostLookup bool) (string, error) {
	if rest, ok := cutHomePrefix(socket); ok {
		home := homeDir
		if home == "" {
			if !allowHostLookup {
				return "", fmt.Errorf("gvx: resolve ~ in the published socket %q: home directory unavailable under host lockdown", socket)
			}
			var err error
			home, err = os.UserHomeDir()
			if err != nil {
				return "", fmt.Errorf("gvx: resolve ~ in the published socket %q: %w", socket, err)
			}
		}
		socket = filepath.Join(home, rest)
	}
	if filepath.IsAbs(socket) {
		return filepath.Clean(socket), nil
	}
	if workDir != "" {
		// On Windows, a rooted path without a drive letter (such as \tmp\d.sock
		// or /tmp/d.sock) resolves against the volume of workDir, matching filepath.Abs.
		if os.PathSeparator == '\\' && (strings.HasPrefix(socket, `\`) || strings.HasPrefix(socket, "/")) {
			if vol := filepath.VolumeName(workDir); vol != "" {
				return filepath.Clean(vol + filepath.FromSlash(socket)), nil
			}
		}
		return filepath.Clean(filepath.Join(workDir, socket)), nil
	}
	if !allowHostLookup {
		return "", fmt.Errorf("gvx: resolve relative published socket %q: working directory unavailable under host lockdown", socket)
	}
	abs, err := filepath.Abs(socket)
	if err != nil {
		return "", fmt.Errorf("gvx: resolve the published socket %q: %w", socket, err)
	}
	return abs, nil
}

func resolvePublishedHostSocket(socket string) (string, error) {
	return resolvePublishedHostSocketWith(socket, "", "", true)
}

func buildPortForwardRule(pfSpec PortForward) (netbackend.PortForwardRule, error) {
	hostIP := pfSpec.BindAddress
	if hostIP == "" {
		hostIP = "127.0.0.1"
	}
	socket := pfSpec.HostSocket
	if socket != "" {
		resolved, err := resolvePublishedHostSocket(socket)
		if err != nil {
			return netbackend.PortForwardRule{}, err
		}
		socket = resolved
	}
	proto := pfSpec.Protocol
	guestIP := netbackend.DefaultGuestIPv4
	if pfSpec.GuestSocket != "" {
		if proto == "" {
			proto = "unix"
		}
		guestIP = ""
	}
	return netbackend.PortForwardRule{
		Proto:       proto,
		HostIP:      hostIP,
		HostPort:    pfSpec.HostPort,
		GuestIP:     guestIP,
		GuestPort:   pfSpec.GuestPort,
		HostSocket:  socket,
		GuestSocket: pfSpec.GuestSocket,
	}, nil
}

// initWireGuardStack initializes the L3 WireGuard tunnel stack and pre-binds
// its UDP socket before lockdown.
func (s *Sandbox) initWireGuardStack() error {
	wgCfg := s.cfg.WireGuardConfig
	if wgCfg == nil {
		rawINI, err := os.ReadFile(s.cfg.WireGuardConfigPath)
		if err != nil {
			return fmt.Errorf("gvx: read WireGuard config %q: %w", s.cfg.WireGuardConfigPath, err)
		}
		parsed, err := netbackend.ParseWireGuardINI(string(rawINI))
		if err != nil {
			return err
		}
		wgCfg = &parsed
	}
	peerPort, err := wireGuardPeerPort(wgCfg.PeerEndpoint)
	if err != nil {
		return err
	}
	if peerPort == 0 && !s.cfg.DisableHostLockdown {
		return fmt.Errorf("%w: network mode %q with host lockdown needs a peer Endpoint to pin the outbound UDP port; set the Endpoint or DisableHostLockdown", ErrInvalidConfig, NetModeWireGuard)
	}
	wgConfig := *wgCfg
	if len(s.cfg.HostDNSServers) > 0 {
		wgConfig.HostDNSServers = s.cfg.HostDNSServers
	}
	wgConfig.Stack = s.stackOptions()
	wgConfig.Tuning = s.cfg.Tuning
	wgEP, err := netbackend.NewWireGuardEndpoint(wgConfig)
	if err != nil {
		return err
	}
	if err := wgEP.PreBindUDP(); err != nil {
		_ = wgEP.Close()
		return err
	}
	st, err := wgEP.Start()
	if err != nil {
		_ = wgEP.Close()
		return err
	}
	s.wgEndpoint = wgEP
	s.wgPeerPort = peerPort
	s.netStack = st
	s.guestResolvConf = wgEP.GuestResolvConf()
	return nil
}

// initPacketLinkStack attaches guest eth0 to Config.LinkConn before lockdown.
func (s *Sandbox) initPacketLinkStack(forRestore bool) error {
	plCfg := netbackend.PacketLinkConfig{
		Conn:   s.cfg.LinkConn,
		MTU:    s.cfg.LinkMTU,
		Stack:  s.stackOptions(),
		Tuning: s.cfg.Tuning,
	}
	// Ownership transfers unconditionally to netbackend, which closes Conn on error.
	s.linkConnTransferred = true
	if forRestore {
		pl, err := netbackend.NewPacketLinkForRestore(plCfg)
		if err != nil {
			return err
		}
		s.packetLink = pl
		s.guestResolvConf = pl.GuestResolvConf()
		return nil
	}
	st, pl, err := netbackend.NewPacketLinkStack(plCfg)
	if err != nil {
		return err
	}
	s.packetLink = pl
	s.netStack = st
	s.guestResolvConf = pl.GuestResolvConf()
	return nil
}

// kernelLogFunc returns the log function of the LOG rules of the root network
// stack. The function holds the kernel weakly. The registry of the log
// functions is global and the network stack, its key, is reachable from the
// kernel. A strong reference from the registry would keep the kernel and the
// stack alive for the life of the process.
func kernelLogFunc(k *kernel.Kernel) netfilter.LogFunc {
	weakKernel := weak.Make(k)
	return func(level int, line string) {
		if live := weakKernel.Value(); live != nil {
			live.KernelLog().Printk(level, line)
		}
	}
}
