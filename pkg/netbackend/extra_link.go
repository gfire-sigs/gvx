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

package netbackend

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"

	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

const (
	// MaxExtraLinks bounds the number of extra L3 packet-link NICs attached
	// alongside NAT eth0 per sandbox.
	MaxExtraLinks = 16

	// MaxManifestExtraNICID bounds saved extra-link NIC IDs in checkpoint
	// manifests so a corrupt bundle cannot spin AdvanceNICIDPast.
	MaxManifestExtraNICID uint32 = 1024

	maxLinuxNICNameLen = 15 // IFNAMSIZ - 1
)

// ExtraPacketLinkConfig configures an extra L3 packet-link NIC attached
// alongside NAT eth0. It reuses the 4-byte big-endian length-prefixed framing
// and socket handling of PacketLink without owning or closing the guest stack.
type ExtraPacketLinkConfig struct {
	// Name is the guest interface name (1..15 bytes, excluding lo and eth0).
	Name string

	// Conn is the pre-connected stream carrying framed L3 IP packets.
	// NewExtraPacketLink takes ownership of Conn and closes it on error or Close.
	Conn net.Conn

	// MTU sets the initial L3 MTU (68..65535). Zero selects
	// DefaultPacketLinkMTU (1500).
	MTU uint32

	// Tuning supplies queue sizes. Zero selects defaults.
	Tuning tuning.Values
}

// ValidateExtraLinkName validates a guest interface name for an extra packet
// link NIC. It rejects empty names, names longer than IFNAMSIZ-1 (15 bytes),
// reserved names (".", "..", "lo", "eth0"), '/', ':', '%', control bytes,
// spaces, DEL, and non-ASCII bytes.
func ValidateExtraLinkName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: extra link name must not be empty", ErrInvalidPacketLinkConfig)
	}
	if len(name) > maxLinuxNICNameLen {
		return fmt.Errorf("%w: extra link name %q exceeds %d bytes", ErrInvalidPacketLinkConfig, name, maxLinuxNICNameLen)
	}
	switch name {
	case ".", "..", LoopbackNICName, Eth0NICName:
		return fmt.Errorf("%w: extra link name %q is reserved", ErrInvalidPacketLinkConfig, name)
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if b <= 0x20 || b >= 0x7f || b == '/' || b == ':' || b == '%' {
			return fmt.Errorf("%w: extra link name %q contains invalid character %q", ErrInvalidPacketLinkConfig, name, b)
		}
	}
	return nil
}

// NewExtraPacketLink validates cfg and tunes socket buffers pre-lockdown
// without attaching a NIC or starting I/O loops. Call AttachExtraNIC and then
// StartLoops after the guest stack is ready. On error, NewExtraPacketLink
// closes cfg.Conn.
func NewExtraPacketLink(cfg ExtraPacketLinkConfig) (*PacketLink, error) {
	fail := func(err error) (*PacketLink, error) {
		if cfg.Conn != nil {
			_ = cfg.Conn.Close()
		}
		return nil, err
	}
	if err := ValidateExtraLinkName(cfg.Name); err != nil {
		return fail(err)
	}
	if err := ValidatePacketLinkConn(cfg.Conn); err != nil {
		return fail(err)
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = DefaultPacketLinkMTU
	}
	if mtu < PacketLinkMinMTU || mtu > PacketLinkMaxMTU {
		return fail(fmt.Errorf("%w: extra link %q MTU %d out of range [%d, %d]", ErrInvalidPacketLinkConfig, cfg.Name, mtu, PacketLinkMinMTU, PacketLinkMaxMTU))
	}
	tunePacketLinkConn(cfg.Conn)
	norm := normalizedPacketLinkConfig{
		conn:     cfg.Conn,
		mtu:      mtu,
		queueLen: cfg.Tuning.Int(tuning.LinkQueueLength),
	}
	loopCtx, loopCancel := context.WithCancel(context.Background())
	return &PacketLink{
		cfg:        norm,
		ownsStack:  false,
		nicName:    cfg.Name,
		loopCtx:    loopCtx,
		loopCancel: loopCancel,
		txCh:       make(chan []byte, norm.queueLen),
	}, nil
}

// AdvanceNICIDPast advances the NIC ID generator of s until returned IDs are
// at least maxID, preventing newly allocated IDs from colliding with saved
// extra-link NIC IDs during restore.
func AdvanceNICIDPast(s *stack.Stack, maxID uint32) {
	if s == nil || maxID <= uint32(Eth0NICID) {
		return
	}
	target := tcpip.NICID(min(maxID, MaxManifestExtraNICID))
	for s.NextNICID() < target {
	}
}

// AttachExtraNIC creates the named extra NIC on s in the up state with no
// addresses or routes (unless saved is non-nil) and without calling s.Restore
// or starting I/O loops. When saved carries a valid NICID above eth0, it
// reuses that ID so preserved routes stay attached to the same interface. Call
// StartLoops after s is ready (and after s.Restore during checkpoint restore).
func (l *PacketLink) AttachExtraNIC(s *stack.Stack, saved *Eth0Config, log *slog.Logger) (tcpip.NICID, error) {
	if s == nil {
		return 0, errors.New("netbackend: stack is nil")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.transportClosed {
		return 0, fmt.Errorf("netbackend: extra link %q is closed", l.nicName)
	}
	if l.started || l.channelEP != nil {
		return 0, fmt.Errorf("netbackend: extra link %q is already attached", l.nicName)
	}
	chEP := channel.New(l.cfg.queueLen, l.cfg.mtu, "")
	linkEP := &packetLinkEndpoint{
		Endpoint: chEP,
		quiesced: &l.quiesced,
	}
	opts := stack.NICOptions{
		Name:   l.nicName,
		MinMTU: PacketLinkMinMTU,
		MaxMTU: PacketLinkMaxMTU,
	}
	nicID, err := createExtraNICWithSavedID(s, linkEP, opts, saved, log)
	if err != nil {
		chEP.Close()
		return 0, err
	}
	if saved != nil {
		if err := saved.applyToNIC(s, nicID, l.nicName, netip.Prefix{}); err != nil && log != nil {
			log.Warn("netbackend: reapply saved extra link settings", "nic", l.nicName, "error", err)
		}
	}
	l.stack = s
	l.channelEP = chEP
	l.nicID = nicID
	return nicID, nil
}

func createExtraNICWithSavedID(s *stack.Stack, linkEP stack.LinkEndpoint, opts stack.NICOptions, saved *Eth0Config, log *slog.Logger) (tcpip.NICID, error) {
	if saved != nil && saved.NICID > uint32(Eth0NICID) && saved.NICID <= MaxManifestExtraNICID {
		wantID := tcpip.NICID(saved.NICID)
		tErr := s.CreateNICWithOptions(wantID, linkEP, opts)
		if tErr == nil {
			return wantID, nil
		}
		if _, dup := tErr.(*tcpip.ErrDuplicateNICID); !dup {
			return 0, fmt.Errorf("netbackend: create %s NIC: %s", opts.Name, tErr)
		}
		if log != nil {
			log.Warn("netbackend: saved extra link NIC ID unavailable; allocating new ID", "nic", opts.Name, "saved_nic_id", wantID)
		}
	}
	nicID := s.NextNICID()
	if tErr := s.CreateNICWithOptions(nicID, linkEP, opts); tErr != nil {
		return 0, fmt.Errorf("netbackend: create %s NIC: %s", opts.Name, tErr)
	}
	return nicID, nil
}

// StartLoops starts the frame I/O goroutines after AttachExtraNIC. On restore,
// call StartLoops only after restored.Restore completes.
func (l *PacketLink) StartLoops() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.transportClosed {
		return fmt.Errorf("netbackend: extra link %q is closed", l.nicName)
	}
	if l.channelEP == nil {
		return fmt.Errorf("netbackend: extra link %q is not attached", l.nicName)
	}
	if l.started {
		return fmt.Errorf("netbackend: extra link %q loops already started", l.nicName)
	}
	l.started = true
	l.startLoopsLocked(l.channelEP)
	return nil
}

// NICName returns the configured guest interface name.
func (l *PacketLink) NICName() string {
	return l.nicName
}

// NICID returns the assigned Netstack NIC ID, or 0 before attachment.
func (l *PacketLink) NICID() tcpip.NICID {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.nicID
}
