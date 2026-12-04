//go:build windows

package netstack

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	afINET                  = 2
	tcpTableOwnerPIDConns   = 4
	mibTCPStateEstab        = 5
	errorInsufficientBuffer = 122
)

var (
	modIPHlpAPI             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modIPHlpAPI.NewProc("GetExtendedTcpTable")
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

func verifyQemuPeer(conn net.Conn, expectedParentPID int) error {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return fmt.Errorf("unsupported qemu peer connection type %T on Windows", conn)
	}
	ra, ok1 := tc.RemoteAddr().(*net.TCPAddr)
	la, ok2 := tc.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 || !ra.IP.IsLoopback() || !la.IP.IsLoopback() {
		return fmt.Errorf("non-loopback peer %v", tc.RemoteAddr())
	}

	r4 := ra.IP.To4()
	l4 := la.IP.To4()
	if r4 == nil || l4 == nil {
		return errors.New("IPv4 loopback required for Windows qemu_listen peer authentication")
	}

	peerPID, err := findWindowsTCPClientPID(r4, uint16(ra.Port), l4, uint16(la.Port))
	if err != nil {
		return fmt.Errorf("lookup Windows TCP peer PID: %w", err)
	}

	if err := verifySameWindowsUser(peerPID); err != nil {
		return fmt.Errorf("verify Windows peer user SID: %w", err)
	}

	if expectedParentPID > 0 && !windowsHasAncestor(peerPID, uint32(expectedParentPID)) {
		return fmt.Errorf("peer pid %d is not a child of expected parent pid %d", peerPID, expectedParentPID)
	}
	return nil
}

func htons16(p uint16) uint32 {
	return uint32((p>>8)&0xff | (p&0xff)<<8)
}

func ipv4ToNativeUint32(ip net.IP) uint32 {
	return binary.LittleEndian.Uint32(ip.To4())
}

func findWindowsTCPClientPID(clientIP net.IP, clientPort uint16, serverIP net.IP, serverPort uint16) (uint32, error) {
	wantLocalAddr := ipv4ToNativeUint32(clientIP)
	wantLocalPort := htons16(clientPort)
	wantRemoteAddr := ipv4ToNativeUint32(serverIP)
	wantRemotePort := htons16(serverPort)

	var size uint32 = 64 * 1024
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		r1, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, // bOrder = FALSE
			uintptr(afINET),
			uintptr(tcpTableOwnerPIDConns),
			0,
		)
		if r1 == errorInsufficientBuffer {
			continue
		}
		if r1 != 0 {
			return 0, fmt.Errorf("GetExtendedTcpTable failed with code %d", r1)
		}
		if len(buf) < 4 {
			return 0, errors.New("short TCP table buffer")
		}
		numEntries := binary.LittleEndian.Uint32(buf[:4])
		rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
		if uintptr(len(buf)) < 4+uintptr(numEntries)*rowSize {
			return 0, errors.New("truncated TCP table")
		}
		rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), numEntries)
		for i := range rows {
			row := rows[i]
			if row.LocalAddr == wantLocalAddr &&
				(row.LocalPort&0xffff) == wantLocalPort &&
				row.RemoteAddr == wantRemoteAddr &&
				(row.RemotePort&0xffff) == wantRemotePort {
				return row.OwningPID, nil
			}
		}
		return 0, errors.New("peer TCP socket not found in ExtendedTcpTable")
	}
	return 0, errors.New("GetExtendedTcpTable buffer sizing failed")
}

func verifySameWindowsUser(peerPID uint32) error {
	var selfTok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &selfTok); err != nil {
		return err
	}
	defer selfTok.Close()
	selfUser, err := selfTok.GetTokenUser()
	if err != nil {
		return err
	}

	peerHandle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, peerPID)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(peerHandle)

	var peerTok windows.Token
	if err := windows.OpenProcessToken(peerHandle, windows.TOKEN_QUERY, &peerTok); err != nil {
		return err
	}
	defer peerTok.Close()
	peerUser, err := peerTok.GetTokenUser()
	if err != nil {
		return err
	}

	if !selfUser.User.Sid.Equals(peerUser.User.Sid) {
		return errors.New("peer process belongs to a different user")
	}
	return nil
}

func windowsProcessCreationTime(pid uint32) (uint64, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return 0, false
	}
	return (uint64(creation.HighDateTime) << 32) | uint64(creation.LowDateTime), true
}

func windowsHasAncestor(pid, target uint32) bool {
	if pid == target {
		return true
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snap)

	parentOf := make(map[uint32]uint32)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return false
	}
	for {
		parentOf[pe.ProcessID] = pe.ParentProcessID
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}

	creationTimes := make(map[uint32]uint64, 5)
	getCreation := func(p uint32) (uint64, bool) {
		if ts, ok := creationTimes[p]; ok {
			return ts, true
		}
		ts, ok := windowsProcessCreationTime(p)
		if !ok {
			return 0, false
		}
		creationTimes[p] = ts
		return ts, true
	}

	cur := pid
	curCreated, ok := getCreation(cur)
	if !ok {
		return false
	}
	for depth := 0; depth < 4 && cur != 0; depth++ {
		if cur == target {
			return true
		}
		next, ok := parentOf[cur]
		if !ok || next == cur || next == 0 {
			return false
		}
		nextCreated, ok := getCreation(next)
		if !ok || nextCreated > curCreated {
			// Alleged parent cannot be queried or was created after the child (PID reuse).
			return false
		}
		cur = next
		curCreated = nextCreated
	}
	return cur == target
}
