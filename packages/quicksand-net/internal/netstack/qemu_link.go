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

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const maxEthernetFrameSize = 65536

// QemuStreamLink bridges QEMU's `-netdev stream` (4-byte big-endian length-prefixed
// raw Ethernet frames) to a gVisor channel.Endpoint.
type QemuStreamLink struct {
	listener   net.Listener
	unixPath   string
	chEP       *channel.Endpoint
	cancel     context.CancelFunc
	wg         sync.WaitGroup
}

// ListenQemuStream binds a listener for QEMU `-netdev stream` ("unix:/path" or "tcp:host:port").
func ListenQemuStream(listenSpec string, chEP *channel.Endpoint) (*QemuStreamLink, error) {
	var ln net.Listener
	var unixPath string
	var err error

	switch {
	case strings.HasPrefix(listenSpec, "unix:"):
		unixPath = strings.TrimPrefix(listenSpec, "unix:")
		_ = os.Remove(unixPath)
		ln, err = net.Listen("unix", unixPath)
		if err == nil {
			_ = os.Chmod(unixPath, 0o600)
		}
	case strings.HasPrefix(listenSpec, "tcp:"):
		addr := strings.TrimPrefix(listenSpec, "tcp:")
		ln, err = net.Listen("tcp", addr)
	default:
		return nil, fmt.Errorf("unsupported qemu_listen %q (expected 'unix:...' or 'tcp:...')", listenSpec)
	}
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", listenSpec, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	link := &QemuStreamLink{
		listener: ln,
		unixPath: unixPath,
		chEP:     chEP,
		cancel:   cancel,
	}
	link.wg.Add(1)
	go link.acceptLoop(ctx)
	return link, nil
}

// Addr returns the listener's bound address.
func (l *QemuStreamLink) Addr() net.Addr {
	return l.listener.Addr()
}

// Close stops accepting connections, closes the listener, and cleans up any Unix socket file.
func (l *QemuStreamLink) Close() error {
	l.cancel()
	err := l.listener.Close()
	l.wg.Wait()
	if l.unixPath != "" {
		_ = os.Remove(l.unixPath)
	}
	return err
}

func (l *QemuStreamLink) acceptLoop(ctx context.Context) {
	defer l.wg.Done()
	for {
		conn, err := l.listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("quicksand-net: qemu accept error: %v", err)
			return
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		l.serveConn(ctx, conn)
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
