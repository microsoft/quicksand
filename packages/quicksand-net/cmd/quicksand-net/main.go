package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/microsoft/quicksand/packages/quicksand-net/internal/netstack"
)

const maxStdinConfigBytes = netstack.MaxPolicyJSONBytes + (1 << 20) // 4 MiB policy + 1 MiB config envelope

type readyPayload struct {
	ProtocolVersion int                    `json:"protocol_version"`
	QemuNetwork     string                 `json:"qemu_network,omitempty"` // "unix" or "tcp"
	QemuAddr        string                 `json:"qemu_addr,omitempty"`    // socket path or "127.0.0.1:port"
	ControlAddr     string                 `json:"control_addr,omitempty"` // "127.0.0.1:port"
	InternalIngress []netstack.ForwardSpec `json:"internal_ingress,omitempty"`
	Forwards        []netstack.ForwardSpec `json:"forwards,omitempty"`
}

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		frag, err := br.ReadSlice('\n')
		out = append(out, frag...)
		if len(out) > maxBytes {
			return nil, fmt.Errorf("stdin config exceeds %d-byte limit", maxBytes)
		}
		if err == nil {
			return out, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(out) > 0 {
			return out, nil
		}
		return nil, err
	}
}

func run(configPath string) error {
	var raw []byte
	var err error
	var stdinWatcher io.Reader
	if configPath == "-" {
		// Read one newline-terminated JSON object from stdin so secrets such as
		// control_token never touch disk, while keeping the same buffered reader
		// open for parent-death EOF detection below.
		br := bufio.NewReader(os.Stdin)
		raw, err = readBoundedLine(br, maxStdinConfigBytes)
		if err != nil {
			return fmt.Errorf("read stdin config: %w", err)
		}
		stdinWatcher = br
	} else {
		raw, err = os.ReadFile(configPath)
		if err != nil {
			return fmt.Errorf("read config: %w", err)
		}
	}

	var cfg netstack.Config
	if err := netstack.DecodeStrictJSON(bytes.NewReader(raw), &cfg); err != nil {
		return fmt.Errorf("parse config: %w", err)
	}

	// Register signal handling before StartEngine binds the QEMU Unix socket so
	// SIGTERM/SIGINT during startup still runs defer eng.Close() and unlinks it.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	eng, err := netstack.StartEngine(cfg, netstack.EngineOptions{})
	if err != nil {
		return fmt.Errorf("start engine: %w", err)
	}
	defer eng.Close()

	select {
	case <-sigCh:
		return nil
	default:
	}

	// Emit one JSON readiness line on stdout so the Python host knows the QEMU
	// stream socket and control HTTP server are bound before spawning QEMU.
	ready := readyPayload{
		ProtocolVersion: netstack.ProtocolVersion,
		InternalIngress: eng.Ingress.InternalList(),
		Forwards:        eng.ListForwards(),
	}
	if eng.Link != nil {
		ready.QemuNetwork = eng.Link.Addr().Network()
		ready.QemuAddr = eng.Link.Addr().String()
	}
	if eng.Control != nil {
		ready.ControlAddr = eng.Control.Addr()
	}
	line, err := json.Marshal(ready)
	if err != nil {
		return fmt.Errorf("marshal ready: %w", err)
	}
	fmt.Println(string(line))

	// Exit cleanly on SIGINT/SIGTERM, when stdin closes in -config - mode
	// (parent process exited), or when the authenticated QEMU stream disconnects
	// (the listener is single-use and already closed, so keeping ingress ports
	// bound after QEMU exits would block replacement sandboxes).
	var stdinEOF chan struct{}
	if stdinWatcher != nil {
		stdinEOF = make(chan struct{})
		go func() {
			_, _ = io.Copy(io.Discard, stdinWatcher)
			close(stdinEOF)
		}()
	}

	var linkDone <-chan struct{}
	if eng.Link != nil {
		linkDone = eng.Link.Done()
	}

	select {
	case <-sigCh:
	case <-stdinEOF:
	case <-linkDone:
	}
	return nil
}

func main() {
	configPath := flag.String("config", "", "path to JSON configuration file (or '-' to read a single JSON line from stdin)")
	flag.Parse()

	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "usage: quicksand-net -config <path|->")
		os.Exit(2)
	}
	if err := run(*configPath); err != nil {
		log.Printf("quicksand-net: %v", err)
		os.Exit(1)
	}
}
