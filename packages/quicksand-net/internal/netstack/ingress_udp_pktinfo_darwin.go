//go:build darwin

package netstack

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

func enableUnixIPv4PacketInfo(fd int) error {
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVPKTINFO, 1)
}

func parseUnixIPv4Cmsg(scm unix.SocketControlMessage, info *udpPacketInfo) {
	if scm.Header.Type != unix.IP_PKTINFO {
		return
	}
	var pi unix.Inet4Pktinfo
	sz := int(unsafe.Sizeof(pi))
	if len(scm.Data) < sz {
		return
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&pi)), sz), scm.Data[:sz])
	dst := netip.AddrFrom4(pi.Addr)
	if !isUsableUDPReplySource(dst) {
		dst = netip.AddrFrom4(pi.Spec_dst)
	}
	if !isUsableUDPReplySource(dst) {
		return
	}
	info.localAddr = dst
	info.ifIndex = pi.Ifindex
}

func marshalUDPPacketInfo(info udpPacketInfo, peer netip.AddrPort) ([]byte, bool) {
	if !isUsableUDPReplySource(info.localAddr) {
		return nil, false
	}
	if info.localAddr.Is4() {
		// Leave Ifindex zero on Darwin: XNU ignores ipi_spec_dst and pins egress to
		// ipi_ifindex when non-zero, breaking host-local cross-interface replies
		// (e.g. loopback client contacting a LAN address).
		pi := unix.Inet4Pktinfo{
			Spec_dst: info.localAddr.As4(),
		}
		return buildUnixCmsg(
			unix.IPPROTO_IP,
			unix.IP_PKTINFO,
			unsafe.Slice((*byte)(unsafe.Pointer(&pi)), int(unsafe.Sizeof(pi))),
		), false
	}
	if info.localAddr.Is6() {
		var ifIdx uint32
		if needsInterfaceScope(info.localAddr, peer.Addr()) {
			ifIdx = info.ifIndex
		}
		return marshalUnixIPv6PktInfo(info.localAddr.As16(), ifIdx), ifIdx > 0
	}
	return nil, false
}
