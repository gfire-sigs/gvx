//go:build linux

// Copyright 2023 The gVisor Authors.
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

// Package stack provides an implementation of plugin.PluginStack
// interface and an implementation of socket.Socket interface.
//
// It glues sentry interfaces with plugin netstack interfaces defined in cgo.
package stack

import (
	"fmt"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/socket/plugin"
	"z.gfire.dev/gvx/pkg/sentry/socket/plugin/cgo"
	"z.gfire.dev/gvx/pkg/tcpip"
)

// Stack is a struct that interacts with third-party network stack.
// It implements inet.Stack and plugin.PluginStack.
type Stack struct {
	inet.Stack

	notifier *Notifier
}

// Socket creation, event registration/removal, and socket release must not
// run while stack.notifier.mu is held. checklocks cannot express these
// exclusions through a pointer-valued global.
var stack *Stack

// Init implements plugin.PluginStack.Init.
func (s *Stack) Init(args *plugin.InitStackArgs) error {
	if err := cgo.InitStack(args.InitStr, args.FDs); err != nil {
		return err
	}
	s.notifier = NewNotifier()
	stack = s
	return nil
}

// Interfaces implements inet.Stack.Interfaces.
func (s *Stack) Interfaces() map[int32]inet.Interface {
	// TODO: support Interfaces
	return make(map[int32]inet.Interface)
}

// InterfaceAddrs implements inet.Stack.InterfaceAddrs.
func (s *Stack) InterfaceAddrs() map[int32][]inet.InterfaceAddr {
	// TODO: support InterfaceAddrs
	return make(map[int32][]inet.InterfaceAddr)
}

// InterfaceIDs implements inet.Stack.InterfaceIDs.
func (s *Stack) InterfaceIDs() []int32 {
	// TODO: support InterfaceIDs
	return nil
}

// AddInterfaceAddr implements inet.Stack.AddInterfaceAddr.
func (s *Stack) AddInterfaceAddr(ctx context.Context, idx int32, addr inet.InterfaceAddr) error {
	return linuxerr.EACCES
}

// RemoveInterfaceAddr implements inet.Stack.RemoveInterfaceAddr.
func (s *Stack) RemoveInterfaceAddr(context.Context, int32, inet.InterfaceAddr) error {
	return linuxerr.EACCES
}

// SupportsIPv6 implements Stack.SupportsIPv6.
func (s *Stack) SupportsIPv6() bool {
	return true
}

// MulticastGroups implements inet.Stack.MulticastGroups.
func (*Stack) MulticastGroups(int) map[int32][]inet.MulticastGroup {
	return nil
}

// Destroy implements inet.Stack.Destroy.
func (*Stack) Destroy() {
}

// Forwarding implements inet.Stack.Forwarding.
func (*Stack) Forwarding(tcpip.NetworkProtocolNumber) bool {
	return false
}

// The plugin stack does not support changing its settings through
// /proc/sys/net. As in hostinet, the following methods reject the writes with
// EACCES, rather than calling the nil embedded inet.Stack.

// SetForwarding implements inet.Stack.SetForwarding.
func (*Stack) SetForwarding(tcpip.NetworkProtocolNumber, bool) error {
	return linuxerr.EACCES
}

// SetIPv6KeepAddrOnDown implements inet.Stack.SetIPv6KeepAddrOnDown.
func (*Stack) SetIPv6KeepAddrOnDown(bool) error {
	return linuxerr.EACCES
}

// TCPReceiveBufferSize implements inet.Stack.TCPReceiveBufferSize.
//
// A write of tcp_rmem reads the sizes before it changes them.
func (*Stack) TCPReceiveBufferSize() (inet.TCPBufferSize, error) {
	return inet.TCPBufferSize{}, linuxerr.EACCES
}

// SetTCPReceiveBufferSize implements inet.Stack.SetTCPReceiveBufferSize.
func (*Stack) SetTCPReceiveBufferSize(inet.TCPBufferSize) error {
	return linuxerr.EACCES
}

// TCPSendBufferSize implements inet.Stack.TCPSendBufferSize.
//
// A write of tcp_wmem reads the sizes before it changes them.
func (*Stack) TCPSendBufferSize() (inet.TCPBufferSize, error) {
	return inet.TCPBufferSize{}, linuxerr.EACCES
}

// SetTCPSendBufferSize implements inet.Stack.SetTCPSendBufferSize.
func (*Stack) SetTCPSendBufferSize(inet.TCPBufferSize) error {
	return linuxerr.EACCES
}

// SetTCPSACKEnabled implements inet.Stack.SetTCPSACKEnabled.
func (*Stack) SetTCPSACKEnabled(bool) error {
	return linuxerr.EACCES
}

// SetTCPRecovery implements inet.Stack.SetTCPRecovery.
func (*Stack) SetTCPRecovery(inet.TCPLossRecovery) error {
	return linuxerr.EACCES
}

// SetAllowExternalLoopbackTraffic implements
// inet.Stack.SetAllowExternalLoopbackTraffic.
func (*Stack) SetAllowExternalLoopbackTraffic(tcpip.NetworkProtocolNumber, bool) error {
	return linuxerr.EACCES
}

// SetPortRange implements inet.Stack.SetPortRange.
func (*Stack) SetPortRange(uint16, uint16) error {
	return linuxerr.EACCES
}

// EnableSaveRestore implements inet.Stack.EnableSaveRestore.
func (*Stack) EnableSaveRestore() error {
	return fmt.Errorf("s/r is not supported for plugin stack")
}

func init() {
	plugin.RegisterPluginStack(&Stack{})
}
