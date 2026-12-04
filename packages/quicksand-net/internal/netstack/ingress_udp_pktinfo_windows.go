//go:build windows

package netstack

import (
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wsaCmsgAlignTo      = int(unsafe.Sizeof(uintptr(0)))
	sizeofWSACmsghdr    = int(unsafe.Sizeof(windows.WSACMSGHDR{}))
	alignedWSACmsghdr   = (sizeofWSACmsghdr + wsaCmsgAlignTo - 1) &^ (wsaCmsgAlignTo - 1)
	sizeofWinInPktinfo  = int(unsafe.Sizeof(windows.IN_PKTINFO{}))
	sizeofWinIn6Pktinfo = int(unsafe.Sizeof(windows.IN6_PKTINFO{}))
)

func wsaCmsgAlign(n int) int {
	return (n + wsaCmsgAlignTo - 1) &^ (wsaCmsgAlignTo - 1)
}

func enableUDPPacketInfo(uc *net.UDPConn, isIPv6 bool) error {
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	err = rawConn.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		if isIPv6 {
			sockErr = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, windows.IPV6_PKTINFO, 1)
			// Best-effort IPv4 pktinfo in case a dual-stack socket is used.
			_ = windows.SetsockoptInt(h, windows.IPPROTO_IP, windows.IP_PKTINFO, 1)
		} else {
			sockErr = windows.SetsockoptInt(h, windows.IPPROTO_IP, windows.IP_PKTINFO, 1)
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

func parseUDPPacketInfo(oob []byte) udpPacketInfo {
	for len(oob) >= sizeofWSACmsghdr {
		var hdr windows.WSACMSGHDR
		copy(unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), sizeofWSACmsghdr), oob[:sizeofWSACmsghdr])
		if hdr.Len < uintptr(alignedWSACmsghdr) || hdr.Len > uintptr(len(oob)) {
			break
		}
		msgLen := int(hdr.Len)
		body := oob[alignedWSACmsghdr:msgLen]
		switch {
		case hdr.Level == windows.IPPROTO_IP && hdr.Type == windows.IP_PKTINFO:
			if len(body) >= sizeofWinInPktinfo {
				var pi windows.IN_PKTINFO
				copy(unsafe.Slice((*byte)(unsafe.Pointer(&pi)), sizeofWinInPktinfo), body[:sizeofWinInPktinfo])
				dst := netip.AddrFrom4(pi.Addr)
				if isUsableUDPReplySource(dst) {
					return udpPacketInfo{localAddr: dst, ifIndex: pi.Ifindex}
				}
			}
		case hdr.Level == windows.IPPROTO_IPV6 && hdr.Type == windows.IPV6_PKTINFO:
			if len(body) >= sizeofWinIn6Pktinfo {
				var pi windows.IN6_PKTINFO
				copy(unsafe.Slice((*byte)(unsafe.Pointer(&pi)), sizeofWinIn6Pktinfo), body[:sizeofWinIn6Pktinfo])
				dst := netip.AddrFrom16(pi.Addr).Unmap()
				if isUsableUDPReplySource(dst) {
					return udpPacketInfo{localAddr: dst, ifIndex: pi.Ifindex}
				}
			}
		}
		next := wsaCmsgAlign(msgLen)
		if next <= 0 || next >= len(oob) {
			break
		}
		oob = oob[next:]
	}
	return udpPacketInfo{}
}

func buildWindowsCmsg(level, typ int32, payload []byte) []byte {
	total := alignedWSACmsghdr + wsaCmsgAlign(len(payload))
	oob := make([]byte, total)
	hdr := windows.WSACMSGHDR{
		Len:   uintptr(alignedWSACmsghdr + len(payload)),
		Level: level,
		Type:  typ,
	}
	copy(oob[:sizeofWSACmsghdr], unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), sizeofWSACmsghdr))
	copy(oob[alignedWSACmsghdr:alignedWSACmsghdr+len(payload)], payload)
	return oob
}

func marshalUDPPacketInfo(info udpPacketInfo, peer netip.AddrPort) ([]byte, bool) {
	if !isUsableUDPReplySource(info.localAddr) {
		return nil, false
	}
	var ifIdx uint32
	if needsInterfaceScope(info.localAddr, peer.Addr()) {
		ifIdx = info.ifIndex
	}
	if info.localAddr.Is4() {
		pi := windows.IN_PKTINFO{
			Addr:    info.localAddr.As4(),
			Ifindex: ifIdx,
		}
		return buildWindowsCmsg(
			windows.IPPROTO_IP,
			windows.IP_PKTINFO,
			unsafe.Slice((*byte)(unsafe.Pointer(&pi)), sizeofWinInPktinfo),
		), ifIdx > 0
	}
	if info.localAddr.Is6() {
		pi := windows.IN6_PKTINFO{
			Addr:    info.localAddr.As16(),
			Ifindex: ifIdx,
		}
		return buildWindowsCmsg(
			windows.IPPROTO_IPV6,
			windows.IPV6_PKTINFO,
			unsafe.Slice((*byte)(unsafe.Pointer(&pi)), sizeofWinIn6Pktinfo),
		), ifIdx > 0
	}
	return nil, false
}
