//go:build darwin

package netstack

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

func verifyQemuPeer(conn net.Conn, expectedParentPID int) error {
	switch c := conn.(type) {
	case *net.UnixConn:
		raw, err := c.SyscallConn()
		if err != nil {
			return fmt.Errorf("syscall conn: %w", err)
		}
		var cred *unix.Xucred
		var credErr error
		var peerPID int
		var pidErr error
		if err := raw.Control(func(fd uintptr) {
			cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
			if expectedParentPID > 0 {
				peerPID, pidErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
			}
		}); err != nil {
			return fmt.Errorf("control fd: %w", err)
		}
		if credErr != nil {
			return fmt.Errorf("LOCAL_PEERCRED: %w", credErr)
		}
		if int(cred.Uid) != os.Getuid() {
			return fmt.Errorf("peer uid %d != current uid %d", cred.Uid, os.Getuid())
		}
		if expectedParentPID > 0 {
			if pidErr != nil {
				return fmt.Errorf("LOCAL_PEERPID: %w", pidErr)
			}
			if !darwinHasAncestor(peerPID, expectedParentPID) {
				return fmt.Errorf("peer pid %d is not a child of expected parent pid %d", peerPID, expectedParentPID)
			}
		}
		return nil
	case *net.TCPConn:
		if expectedParentPID > 0 {
			return fmt.Errorf("TCP qemu_listen is not permitted on macOS when peer parent PID authentication is requested; use unix socket")
		}
		ra, ok := c.RemoteAddr().(*net.TCPAddr)
		if !ok || !ra.IP.IsLoopback() {
			return fmt.Errorf("non-loopback peer %v", c.RemoteAddr())
		}
		return nil
	default:
		return fmt.Errorf("unsupported qemu peer connection type %T", conn)
	}
}

func darwinHasAncestor(pid, target int) bool {
	cur := pid
	for depth := 0; depth < 4 && cur > 1; depth++ {
		if cur == target {
			return true
		}
		kp, err := unix.SysctlKinfoProc("kern.proc.pid", cur)
		if err != nil {
			return false
		}
		ppid := int(kp.Eproc.Ppid)
		if ppid == cur || ppid <= 0 {
			return false
		}
		cur = ppid
	}
	return false
}
