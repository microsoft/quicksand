//go:build linux

package netstack

import (
	"math"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

func enableUnixIPv4PacketInfo(fd int) error {
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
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
	// Prefer ipi_spec_dst (the local unicast address the kernel associates with
	// the packet, which equals ipi_addr for unicast and avoids subnet broadcast
	// destination addresses), falling back to ipi_addr if unset.
	dst := netip.AddrFrom4(pi.Spec_dst)
	if !isUsableUDPReplySource(dst) {
		dst = netip.AddrFrom4(pi.Addr)
	}
	if !isUsableUDPReplySource(dst) {
		return
	}
	var ifIdx uint32
	if pi.Ifindex > 0 {
		ifIdx = uint32(pi.Ifindex)
	}
	info.localAddr = dst
	info.ifIndex = ifIdx
}

func marshalUDPPacketInfo(info udpPacketInfo, peer netip.AddrPort) []byte {
	if !isUsableUDPReplySource(info.localAddr) {
		return nil
	}
	var ifIdx uint32
	if needsInterfaceScope(info.localAddr, peer.Addr()) {
		ifIdx = info.ifIndex
	}
	if info.localAddr.Is4() {
		// Pin ipi_ifindex only for link-local addresses. For cross-interface
		// host-local replies (e.g., 127.0.0.1 client -> eth0 IP), Linux reports
		// eth0's ifindex on receive, and setting ipi_ifindex to eth0 on send
		// forces egress onto eth0 (silently dropping replies to 127.0.0.1).
		var linuxIfIdx int32
		if ifIdx > 0 && ifIdx <= math.MaxInt32 {
			linuxIfIdx = int32(ifIdx)
		}
		pi := unix.Inet4Pktinfo{
			Ifindex:  linuxIfIdx,
			Spec_dst: info.localAddr.As4(),
		}
		return buildUnixCmsg(
			unix.IPPROTO_IP,
			unix.IP_PKTINFO,
			unsafe.Slice((*byte)(unsafe.Pointer(&pi)), int(unsafe.Sizeof(pi))),
		)
	}
	if info.localAddr.Is6() {
		return marshalUnixIPv6PktInfo(info.localAddr.As16(), ifIdx)
	}
	return nil
}
