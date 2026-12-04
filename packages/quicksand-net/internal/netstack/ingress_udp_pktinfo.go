package netstack

import (
	"net"
	"net/netip"
)

const udpOOBBufSize = 256

// udpPacketInfo captures the local destination address and receiving interface
// of a UDP datagram received on a wildcard-bound ingress socket so replies can
// originate from the same local address the client contacted.
type udpPacketInfo struct {
	localAddr netip.Addr
	ifIndex   uint32
}

func isUsableUDPReplySource(addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	if addr.Is4() && addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	return true
}

func needsInterfaceScope(localAddr, peerAddr netip.Addr) bool {
	return localAddr.IsLinkLocalUnicast() || peerAddr.IsLinkLocalUnicast()
}

func writeUDPReply(
	pc net.PacketConn,
	uc *net.UDPConn,
	payload []byte,
	peer net.Addr,
	peerAP netip.AddrPort,
	pktInfo udpPacketInfo,
) {
	if uc == nil || !peerAP.IsValid() {
		_, _ = pc.WriteTo(payload, peer)
		return
	}
	if !pktInfo.localAddr.IsValid() {
		_, _, _ = uc.WriteMsgUDPAddrPort(payload, nil, peerAP)
		return
	}
	oob := marshalUDPPacketInfo(pktInfo, peerAP)
	_, _, err := uc.WriteMsgUDPAddrPort(payload, oob, peerAP)
	if err != nil {
		// Fall back to kernel default source selection if the OS rejects the
		// pinned source address (e.g., an interface IP removed mid-session or
		// an unconfigured 127/8 loopback alias on Windows).
		_, _, _ = uc.WriteMsgUDPAddrPort(payload, nil, peerAP)
	}
}
