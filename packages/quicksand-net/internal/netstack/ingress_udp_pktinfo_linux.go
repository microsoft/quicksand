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
	dst := netip.AddrFrom4(pi.Addr)
	if !isUsableUDPReplySource(dst) {
		dst = netip.AddrFrom4(pi.Spec_dst)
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

func marshalUDPPacketInfo(info udpPacketInfo, _ netip.AddrPort) ([]byte, bool) {
	if !isUsableUDPReplySource(info.localAddr) {
		return nil, false
	}
	if info.localAddr.Is4() {
		var ifIdx int32
		if info.ifIndex > 0 && info.ifIndex <= math.MaxInt32 {
			ifIdx = int32(info.ifIndex)
		}
		pi := unix.Inet4Pktinfo{
			Ifindex:  ifIdx,
			Spec_dst: info.localAddr.As4(),
		}
		return buildUnixCmsg(
			unix.IPPROTO_IP,
			unix.IP_PKTINFO,
			unsafe.Slice((*byte)(unsafe.Pointer(&pi)), int(unsafe.Sizeof(pi))),
		), ifIdx > 0
	}
	if info.localAddr.Is6() {
		return marshalUnixIPv6PktInfo(info.localAddr.As16(), info.ifIndex), info.ifIndex > 0
	}
	return nil, false
}
