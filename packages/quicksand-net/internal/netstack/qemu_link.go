package netstack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	maxEthernetFrameSize = 65536
	qemuAuthLogBurst     = 5
	qemuAuthLogInterval  = 100
	qemuAuthBackoffAfter = 32
	qemuAuthBackoffDelay = 10 * time.Millisecond
)

// ErrQemuPeerAlreadyAuthorized is returned if AuthorizePeerPID is called more than once.
var ErrQemuPeerAlreadyAuthorized = errors.New("qemu peer PID already authorized")

// QemuStreamLink bridges QEMU's `-netdev stream` (4-byte big-endian length-prefixed
// raw Ethernet frames) to a gVisor channel.Endpoint. Accepts exactly ONE authenticated
// QEMU peer connection, immediately closes the listener (and unlinks any Unix socket),
// and stops when that connection terminates.
type QemuStreamLink struct {
	listener          net.Listener
	createdUnixPath   string
	createdUnixInfo   os.FileInfo
	expectedParentPID int
	deferPeerAuth     bool
	peerMu            sync.Mutex
	authorizedPeerPID int
	peerReady         chan struct{}
	chEP              *channel.Endpoint
	cancel            context.CancelFunc
	closeMu           sync.Mutex
	listenerClosed    bool
	// peerVerifier defaults to verifyQemuPeer (injectable in unit tests).
	peerVerifier func(conn net.Conn, expectedParentPID int) error
	done         chan struct{}
	wg           sync.WaitGroup
}

func removeUnixSocketIfSame(path string, expected os.FileInfo) {
	if path == "" || expected == nil {
		return
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode().Type() == os.ModeSocket && os.SameFile(expected, fi) {
		_ = os.Remove(path)
	}
}

// ListenQemuStream binds a listener for QEMU `-netdev stream` ("unix:/path" or "tcp:127.0.0.1:0").
// Refuses to overwrite an existing file at a Unix socket path and refuses non-loopback TCP binds.
func ListenQemuStream(listenSpec string, chEP *channel.Endpoint, expectedParentPID int) (*QemuStreamLink, error) {
	return listenQemuStreamWithVerifier(listenSpec, chEP, expectedParentPID, false, verifyQemuPeer)
}

// ListenQemuStreamDeferred binds a QEMU stream listener that defers accepting connections
// until AuthorizePeerPID registers the specific per-sandbox QEMU/reaper ancestor PID.
func ListenQemuStreamDeferred(listenSpec string, chEP *channel.Endpoint) (*QemuStreamLink, error) {
	return listenQemuStreamWithVerifier(listenSpec, chEP, 0, true, verifyQemuPeer)
}

func listenQemuStreamWithVerifier(
	listenSpec string,
	chEP *channel.Endpoint,
	expectedParentPID int,
	deferPeerAuth bool,
	verifier func(net.Conn, int) error,
) (*QemuStreamLink, error) {
	var ln net.Listener
	var createdUnixPath string
	var createdUnixInfo os.FileInfo
	var err error

	switch {
	case strings.HasPrefix(listenSpec, "unix:"):
		unixPath := strings.TrimPrefix(listenSpec, "unix:")
		if unixPath == "" {
			return nil, errors.New("empty unix socket path in qemu_listen")
		}
		if _, statErr := os.Lstat(unixPath); statErr == nil {
			return nil, fmt.Errorf("refusing to overwrite existing path %q for qemu_listen", unixPath)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, fmt.Errorf("stat qemu_listen path %q: %w", unixPath, statErr)
		}
		ln, err = net.Listen("unix", unixPath)
		if err == nil {
			// Disable net.UnixListener's automatic unlink-on-Close so closing
			// never deletes a path that was replaced after bind; cleanup checks
			// recorded FileInfo identity via os.SameFile first.
			if ul, ok := ln.(*net.UnixListener); ok {
				ul.SetUnlinkOnClose(false)
			}
			fi, lstatErr := os.Lstat(unixPath)
			if lstatErr != nil {
				_ = ln.Close()
				return nil, fmt.Errorf("stat bound qemu socket %q: %w", unixPath, lstatErr)
			}
			createdUnixPath = unixPath
			createdUnixInfo = fi
			if chmodErr := os.Chmod(unixPath, 0o600); chmodErr != nil {
				_ = ln.Close()
				removeUnixSocketIfSame(unixPath, createdUnixInfo)
				return nil, fmt.Errorf("chmod qemu socket %q: %w", unixPath, chmodErr)
			}
		}
	case strings.HasPrefix(listenSpec, "tcp:"):
		addr := strings.TrimPrefix(listenSpec, "tcp:")
		if err := requireLoopbackListenAddr(addr); err != nil {
			return nil, fmt.Errorf("qemu_listen %q: %w", listenSpec, err)
		}
		ln, err = net.Listen("tcp", addr)
	default:
		return nil, fmt.Errorf("unsupported qemu_listen %q (expected 'unix:...' or 'tcp:...')", listenSpec)
	}
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", listenSpec, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	link := &QemuStreamLink{
		listener:          ln,
		createdUnixPath:   createdUnixPath,
		createdUnixInfo:   createdUnixInfo,
		expectedParentPID: expectedParentPID,
		deferPeerAuth:     deferPeerAuth,
		peerReady:         make(chan struct{}),
		chEP:              chEP,
		cancel:            cancel,
		peerVerifier:      verifier,
		done:              make(chan struct{}),
	}
	link.wg.Add(1)
	go link.acceptLoop(ctx)
	return link, nil
}

// AuthorizePeerPID registers the specific per-sandbox QEMU or reaper ancestor PID
// allowed to connect to this link. Write-once so a live link cannot be re-targeted.
func (l *QemuStreamLink) AuthorizePeerPID(pid int) error {
	if pid <= 0 {
		return errors.New("qemu peer pid must be > 0")
	}
	l.peerMu.Lock()
	defer l.peerMu.Unlock()
	if !l.deferPeerAuth {
		return errors.New("qemu_defer_peer_auth is not enabled on this link")
	}
	if l.authorizedPeerPID != 0 {
		return fmt.Errorf("%w: pid=%d", ErrQemuPeerAlreadyAuthorized, l.authorizedPeerPID)
	}
	l.authorizedPeerPID = pid
	close(l.peerReady)
	return nil
}

// Addr returns the listener's bound address.
func (l *QemuStreamLink) Addr() net.Addr {
	return l.listener.Addr()
}

// Done returns a channel that closes when the single authenticated QEMU stream
// disconnects (or the link is closed).
func (l *QemuStreamLink) Done() <-chan struct{} {
	return l.done
}

func (l *QemuStreamLink) closeListener() error {
	l.closeMu.Lock()
	if l.listenerClosed {
		l.closeMu.Unlock()
		return nil
	}
	l.listenerClosed = true
	unixPath := l.createdUnixPath
	unixInfo := l.createdUnixInfo
	l.createdUnixPath = ""
	l.createdUnixInfo = nil
	l.closeMu.Unlock()

	err := l.listener.Close()
	removeUnixSocketIfSame(unixPath, unixInfo)
	return err
}

// Close stops accepting connections, closes the listener, and cleans up any Unix socket file.
func (l *QemuStreamLink) Close() error {
	l.cancel()
	err := l.closeListener()
	l.wg.Wait()
	return err
}

func (l *QemuStreamLink) acceptLoop(ctx context.Context) {
	// LIFO defer order ensures l.wg reaches 0 before l.done closes so callers
	// waking on <-l.Done() do not contend with Close()'s wg.Wait().
	defer func() {
		if l.done != nil {
			close(l.done)
		}
	}()
	defer l.wg.Done()
	expectedPID := l.expectedParentPID
	if l.deferPeerAuth {
		select {
		case <-l.peerReady:
			l.peerMu.Lock()
			expectedPID = l.authorizedPeerPID
			l.peerMu.Unlock()
		case <-ctx.Done():
			return
		}
	}
	rejected := 0
	var acceptDelay time.Duration
	for {
		conn, err := l.listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if acceptDelay == 0 {
				acceptDelay = 5 * time.Millisecond
			} else if acceptDelay < time.Second {
				acceptDelay *= 2
				if acceptDelay > time.Second {
					acceptDelay = time.Second
				}
			}
			log.Printf("quicksand-net: qemu transient accept error (retrying in %v): %v", acceptDelay, err)
			timer := time.NewTimer(acceptDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		acceptDelay = 0

		if err := l.peerVerifier(conn, expectedPID); err != nil {
			_ = conn.Close()
			rejected++
			// Rate-limit logs and apply a short backoff after bursts, but NEVER close
			// the listener: an unauthorized local process probing the Windows loopback
			// port must not permanently forfeit the link before legitimate QEMU connects.
			if rejected <= qemuAuthLogBurst || rejected%qemuAuthLogInterval == 0 {
				log.Printf("quicksand-net: rejected unauthorized qemu peer (%v, count=%d): %v", conn.RemoteAddr(), rejected, err)
			}
			if rejected >= qemuAuthBackoffAfter {
				timer := time.NewTimer(qemuAuthBackoffDelay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			continue
		}

		// Close listener and unlink Unix socket immediately after accepting the single
		// authenticated QEMU connection so no other local process can connect later.
		_ = l.closeListener()

		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		l.serveConn(ctx, conn)
		return
	}
}

// serveConn pumps length-prefixed Ethernet frames bidirectionally between conn and chEP.
func (l *QemuStreamLink) serveConn(parentCtx context.Context, conn net.Conn) {
	connCtx, cancel := context.WithCancel(parentCtx)
	defer cancel()
	defer conn.Close()

	// Cancel conn reads when context terminates.
	done := make(chan struct{})
	go func() {
		select {
		case <-connCtx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	defer close(done)

	var wg sync.WaitGroup
	wg.Add(2)

	// Guest (QEMU) -> gVisor netstack
	go func() {
		defer wg.Done()
		defer cancel()
		if err := PumpQemuToEndpoint(conn, l.chEP); err != nil && connCtx.Err() == nil && !errors.Is(err, io.EOF) {
			log.Printf("quicksand-net: qemu->stack read ended: %v", err)
		}
	}()

	// gVisor netstack -> Guest (QEMU)
	go func() {
		defer wg.Done()
		defer cancel()
		if err := PumpEndpointToQemu(connCtx, l.chEP, conn); err != nil && connCtx.Err() == nil {
			log.Printf("quicksand-net: stack->qemu write ended: %v", err)
		}
	}()

	wg.Wait()
}

// PumpQemuToEndpoint reads 4-byte BE length-prefixed Ethernet frames from r and injects them into chEP.
func PumpQemuToEndpoint(r io.Reader, chEP *channel.Endpoint) error {
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return err
		}
		frameLen := binary.BigEndian.Uint32(hdr[:])
		if frameLen == 0 || frameLen > maxEthernetFrameSize {
			return fmt.Errorf("invalid ethernet frame length %d", frameLen)
		}
		frame := make([]byte, frameLen)
		if _, err := io.ReadFull(r, frame); err != nil {
			return err
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(frame),
		})
		// ethernet.Endpoint parses the EtherType from the 14-byte header and ignores protocol arg.
		chEP.InjectInbound(0, pkt)
		pkt.DecRef()
	}
}

// PumpEndpointToQemu reads outbound Ethernet frames from chEP and writes them with 4-byte BE length prefixes.
func PumpEndpointToQemu(ctx context.Context, chEP *channel.Endpoint, w io.Writer) error {
	var hdr [4]byte
	for {
		pkt := chEP.ReadContext(ctx)
		if pkt == nil {
			return ctx.Err()
		}
		view := pkt.ToView()
		data := view.AsSlice()
		binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
		_, err := writeAll(w, hdr[:], data)
		view.Release()
		pkt.DecRef()
		if err != nil {
			return err
		}
	}
}

func writeAll(w io.Writer, a, b []byte) (int, error) {
	bufs := net.Buffers{a, b}
	n, err := bufs.WriteTo(w)
	return int(n), err
}
