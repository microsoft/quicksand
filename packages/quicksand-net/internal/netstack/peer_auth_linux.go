//go:build linux

package netstack

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func verifyQemuPeer(conn net.Conn, expectedParentPID int) error {
	switch c := conn.(type) {
	case *net.UnixConn:
		raw, err := c.SyscallConn()
		if err != nil {
			return fmt.Errorf("syscall conn: %w", err)
		}
		var ucred *unix.Ucred
		var credErr error
		if err := raw.Control(func(fd uintptr) {
			ucred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		}); err != nil {
			return fmt.Errorf("control fd: %w", err)
		}
		if credErr != nil {
			return fmt.Errorf("SO_PEERCRED: %w", credErr)
		}
		if int(ucred.Uid) != os.Getuid() {
			return fmt.Errorf("peer uid %d != current uid %d", ucred.Uid, os.Getuid())
		}
		if expectedParentPID > 0 && !linuxHasAncestor(int(ucred.Pid), expectedParentPID) {
			return fmt.Errorf("peer pid %d is not a child of expected parent pid %d", ucred.Pid, expectedParentPID)
		}
		return nil
	case *net.TCPConn:
		if expectedParentPID > 0 {
			return fmt.Errorf("TCP qemu_listen is not permitted on Linux when peer parent PID authentication is requested; use unix socket")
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

func linuxHasAncestor(pid, target int) bool {
	cur := pid
	for depth := 0; depth < 4 && cur > 1; depth++ {
		if cur == target {
			return true
		}
		ppid, ok := linuxParentPID(cur)
		if !ok || ppid == cur {
			return false
		}
		cur = ppid
	}
	return false
}

func linuxParentPID(pid int) (int, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	s := string(data)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return 0, false
	}
	fields := strings.Fields(s[idx+2:])
	// fields[0] is state, fields[1] is ppid
	if len(fields) < 2 {
		return 0, false
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, false
	}
	return ppid, true
}
