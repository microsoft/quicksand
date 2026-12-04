package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestFileConfigModeStaysAliveWithClosedStdin(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "quicksand-net")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}

	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	cfgPath := filepath.Join(dir, "cfg.json")
	cfgJSON := `{"qemu_listen":"tcp:127.0.0.1:0","control_token":"test-token-0123456789abcdef0123456789abcdef","policy":{"default_egress":"deny"}}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// Open os.DevNull for stdin so EOF is immediate.
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open devnull: %v", err)
	}
	defer devNull.Close()

	var stderr bytes.Buffer
	cmd := exec.Command(bin, "-config", cfgPath)
	cmd.Stdin = devNull
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start binary: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		_ = cmd.Process.Kill()
		<-done
	}()

	readyLine, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("read readiness line: %v (stderr: %s)", err, stderr.String())
	}
	var ready readyPayload
	if err := json.Unmarshal([]byte(readyLine), &ready); err != nil {
		t.Fatalf("unmarshal readiness %q: %v", readyLine, err)
	}
	if ready.ControlAddr == "" {
		t.Fatalf("expected non-empty control_addr in %q", readyLine)
	}

	select {
	case err := <-done:
		t.Fatalf("quicksand-net -config <file> exited immediately with closed stdin: %v (stderr: %s)", err, stderr.String())
	case <-time.After(150 * time.Millisecond):
		// Still running cleanly despite closed stdin.
	}
}

func TestStdinConfigModeExitsOnStdinEOF(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "quicksand-net")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}

	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	cfgJSON := `{"qemu_listen":"tcp:127.0.0.1:0","control_token":"test-token-0123456789abcdef0123456789abcdef","policy":{"default_egress":"deny"}}` + "\n"

	var stderr bytes.Buffer
	cmd := exec.Command(bin, "-config", "-")
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start binary: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	if _, err := stdin.Write([]byte(cfgJSON)); err != nil {
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("write stdin config: %v", err)
	}

	readyLine, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("read readiness line: %v (stderr: %s)", err, stderr.String())
	}
	var ready readyPayload
	if err := json.Unmarshal([]byte(readyLine), &ready); err != nil {
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("unmarshal readiness %q: %v", readyLine, err)
	}
	if ready.ControlAddr == "" {
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("expected non-empty control_addr in %q", readyLine)
	}

	// Closing stdin must trigger a clean exit in -config - mode.
	if err := stdin.Close(); err != nil {
		t.Fatalf("close stdin: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected clean exit on stdin EOF, got %v (stderr: %s)", err, stderr.String())
		}
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("quicksand-net -config - did not exit after stdin EOF")
	}
}
