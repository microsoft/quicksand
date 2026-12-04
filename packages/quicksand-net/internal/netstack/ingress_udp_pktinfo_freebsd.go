//go:build freebsd

package netstack

import (
	"encoding/binary"
	"net/netip"

	"golang.org/x/sys/unix"
)

func enableUnixIPv4PacketInfo(fd int) error {
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVDSTADDR, 1); err != nil {
		return err
	}
	// Best-effort interface index capture for session keying.
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVIF, 1)
	return nil
}

func parseUnixIPv4Cmsg(scm unix.SocketControlMessage, info *udpPacketInfo) {
	switch scm.Header.Type {
	case unix.IP_RECVDSTADDR:
		if len(scm.Data) < 4 {
			return
		}
		var ip [4]byte
		copy(ip[:], scm.Data[:4])
		dst := netip.AddrFrom4(ip)
		if isUsableUDPReplySource(dst) {
			info.localAddr = dst
		}
	case unix.IP_RECVIF:
		// sockaddr_dl starts with: uint8 sdl_len, uint8 sdl_family, uint16 sdl_index.
		if len(scm.Data) >= 4 {
			info.ifIndex = uint32(binary.NativeEndian.Uint16(scm.Data[2:4]))
		}
	}
}

func marshalUDPPacketInfo(info udpPacketInfo, peer netip.AddrPort) ([]byte, bool) {
	if !isUsableUDPReplySource(info.localAddr) {
		return nil, false
	}
	if info.localAddr.Is4() {
		ip4 := info.localAddr.As4()
		return buildUnixCmsg(unix.IPPROTO_IP, unix.IP_SENDSRCADDR, ip4[:]), false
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
