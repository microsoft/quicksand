//go:build !linux && !darwin && !windows

package netstack

import (
	"fmt"
	"net"
)

func verifyQemuPeer(conn net.Conn, expectedParentPID int) error {
	if expectedParentPID > 0 {
		return fmt.Errorf("peer process verification is not supported on this platform (expected parent pid %d)", expectedParentPID)
	}
	switch c := conn.(type) {
	case *net.UnixConn:
		return nil
	case *net.TCPConn:
		ra, ok := c.RemoteAddr().(*net.TCPAddr)
		if !ok || !ra.IP.IsLoopback() {
			return fmt.Errorf("non-loopback peer %v", c.RemoteAddr())
		}
		return nil
	default:
		return fmt.Errorf("unsupported qemu peer connection type %T", conn)
	}
}
