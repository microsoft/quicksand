//go:build !linux && !darwin && !freebsd && !windows

package netstack

import (
	"net"
	"net/netip"
)

func enableUDPPacketInfo(_ *net.UDPConn, _ bool) error {
	return nil
}

func parseUDPPacketInfo(_ []byte) udpPacketInfo {
	return udpPacketInfo{}
}

func marshalUDPPacketInfo(_ udpPacketInfo, _ netip.AddrPort) ([]byte, bool) {
	return nil, false
}
