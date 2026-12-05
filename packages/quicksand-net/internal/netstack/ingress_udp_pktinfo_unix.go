//go:build linux || darwin || freebsd

package netstack

import (
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func enableUDPPacketInfo(uc *net.UDPConn, isIPv6 bool) error {
	if isIPv6 {
		if err := ipv6.NewPacketConn(uc).SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true); err != nil {
			return err
		}
		// Best-effort IPv4 pktinfo in case a dual-stack socket is used.
		_ = ipv4.NewPacketConn(uc).SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true)
		return nil
	}
	return ipv4.NewPacketConn(uc).SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true)
}

func parseUDPPacketInfo(oob []byte) udpPacketInfo {
	if len(oob) == 0 {
		return udpPacketInfo{}
	}
	var cm6 ipv6.ControlMessage
	if err := cm6.Parse(oob); err == nil && cm6.Dst != nil {
		if dst, ok := netip.AddrFromSlice(cm6.Dst); ok {
			dst = dst.Unmap()
			if isUsableUDPReplySource(dst) {
				return udpPacketInfo{localAddr: dst, ifIndex: uint32(max(0, cm6.IfIndex))}
			}
		}
	}
	var cm4 ipv4.ControlMessage
	if err := cm4.Parse(oob); err == nil && cm4.Dst != nil {
		if dst, ok := netip.AddrFromSlice(cm4.Dst); ok {
			dst = dst.Unmap()
			if isUsableUDPReplySource(dst) {
				return udpPacketInfo{localAddr: dst, ifIndex: uint32(max(0, cm4.IfIndex))}
			}
		}
	}
	return udpPacketInfo{}
}

func marshalUDPPacketInfo(info udpPacketInfo, peer netip.AddrPort) []byte {
	if !isUsableUDPReplySource(info.localAddr) {
		return nil
	}
	var ifIdx int
	if needsInterfaceScope(info.localAddr, peer.Addr()) {
		ifIdx = int(info.ifIndex)
	}
	if info.localAddr.Is4() {
		return (&ipv4.ControlMessage{
			Src:     info.localAddr.AsSlice(),
			IfIndex: ifIdx,
		}).Marshal()
	}
	if info.localAddr.Is6() {
		return (&ipv6.ControlMessage{
			Src:     info.localAddr.AsSlice(),
			IfIndex: ifIdx,
		}).Marshal()
	}
	return nil
}
