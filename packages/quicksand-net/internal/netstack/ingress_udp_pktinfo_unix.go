//go:build linux || darwin || freebsd

package netstack

import (
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

func enableUDPPacketInfo(uc *net.UDPConn, isIPv6 bool) error {
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	err = rawConn.Control(func(fd uintptr) {
		if isIPv6 {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
			// Best-effort IPv4 pktinfo in case a dual-stack socket is used.
			_ = enableUnixIPv4PacketInfo(int(fd))
		} else {
			sockErr = enableUnixIPv4PacketInfo(int(fd))
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

func parseUDPPacketInfo(oob []byte) udpPacketInfo {
	if len(oob) == 0 {
		return udpPacketInfo{}
	}
	scms, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return udpPacketInfo{}
	}
	var info udpPacketInfo
	for _, scm := range scms {
		switch scm.Header.Level {
		case unix.IPPROTO_IP:
			parseUnixIPv4Cmsg(scm, &info)
		case unix.IPPROTO_IPV6:
			if scm.Header.Type == unix.IPV6_PKTINFO {
				if v6 := parseUnixIPv6PktInfo(scm.Data); v6.localAddr.IsValid() {
					info = v6
				}
			}
		}
	}
	if !info.localAddr.IsValid() {
		return udpPacketInfo{}
	}
	return info
}

func parseUnixIPv6PktInfo(data []byte) udpPacketInfo {
	var pi unix.Inet6Pktinfo
	sz := int(unsafe.Sizeof(pi))
	if len(data) < sz {
		return udpPacketInfo{}
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&pi)), sz), data[:sz])
	dst := netip.AddrFrom16(pi.Addr).Unmap()
	if !isUsableUDPReplySource(dst) {
		return udpPacketInfo{}
	}
	return udpPacketInfo{localAddr: dst, ifIndex: pi.Ifindex}
}

func marshalUnixIPv6PktInfo(ip [16]byte, ifIndex uint32) []byte {
	pi := unix.Inet6Pktinfo{
		Addr:    ip,
		Ifindex: ifIndex,
	}
	return buildUnixCmsg(
		unix.IPPROTO_IPV6,
		unix.IPV6_PKTINFO,
		unsafe.Slice((*byte)(unsafe.Pointer(&pi)), int(unsafe.Sizeof(pi))),
	)
}

func buildUnixCmsg(level, typ int32, payload []byte) []byte {
	oob := make([]byte, unix.CmsgSpace(len(payload)))
	var hdr unix.Cmsghdr
	hdr.Level = level
	hdr.Type = typ
	hdr.SetLen(unix.CmsgLen(len(payload)))
	hdrSize := int(unsafe.Sizeof(hdr))
	copy(oob[:hdrSize], unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), hdrSize))
	dataOff := unix.CmsgLen(0)
	copy(oob[dataOff:dataOff+len(payload)], payload)
	return oob
}
