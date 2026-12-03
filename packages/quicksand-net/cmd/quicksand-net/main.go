package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/microsoft/quicksand/packages/quicksand-net/internal/netstack"
)

type readyPayload struct {
	QemuNetwork string `json:"qemu_network"` // "unix" or "tcp"
	QemuAddr    string `json:"qemu_addr"`    // socket path or "127.0.0.1:port"
	ControlAddr string `json:"control_addr"` // "127.0.0.1:port"
}

func main() {
	configPath := flag.String("config", "", "path to JSON configuration file")
	flag.Parse()

	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "usage: quicksand-net -config <path>")
		os.Exit(2)
	}

	raw, err := os.ReadFile(*configPath)
	if err != nil {
		log.Fatalf("quicksand-net: read config: %v", err)
	}

	var cfg netstack.Config
	if err := netstack.DecodeStrictJSON(bytes.NewReader(raw), &cfg); err != nil {
		log.Fatalf("quicksand-net: parse config: %v", err)
	}

	eng, err := netstack.StartEngine(cfg, netstack.EngineOptions{})
	if err != nil {
		log.Fatalf("quicksand-net: start engine: %v", err)
	}
	defer eng.Close()

	// Emit one JSON readiness line on stdout so the Python host knows the QEMU
	// stream socket and control HTTP server are bound before spawning QEMU.
	ready := readyPayload{
		QemuNetwork: eng.Link.Addr().Network(),
		QemuAddr:    eng.Link.Addr().String(),
		ControlAddr: eng.Control.Addr(),
	}
	line, err := json.Marshal(ready)
	if err != nil {
		log.Fatalf("quicksand-net: marshal ready: %v", err)
	}
	fmt.Println(string(line))

	// Exit cleanly on SIGINT/SIGTERM or when stdin closes (parent process exited).
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	stdinEOF := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		close(stdinEOF)
	}()

	select {
	case <-sigCh:
	case <-stdinEOF:
	}
}
