//go:build darwin

package netstack

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestDarwinHostResolverScutilFailClosed(t *testing.T) {
	resolvPath := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(resolvPath, []byte("nameserver 1.1.1.1\n"), 0o600); err != nil {
		t.Fatalf("write resolv.conf: %v", err)
	}

	t.Run("scutil_command_error_fails_closed", func(t *testing.T) {
		r := &darwinHostResolver{
			base:           net.DefaultResolver,
			resolvConfPath: resolvPath,
			scutilFn: func(context.Context) (string, error) {
				return "", errors.New("scutil exited with status 1")
			},
		}
		srvs, err := r.serversForDomain(context.Background(), "api.corp.internal")
		if err == nil || len(srvs) != 0 {
			t.Fatalf("expected fail-closed error on scutil failure, got srvs=%v err=%v", srvs, err)
		}
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsTemporary {
			t.Fatalf("expected temporary *net.DNSError, got %T %v", err, err)
		}
	})

	t.Run("scutil_empty_output_fails_closed", func(t *testing.T) {
		r := &darwinHostResolver{
			base:           net.DefaultResolver,
			resolvConfPath: resolvPath,
			scutilFn: func(context.Context) (string, error) {
				return "DNS configuration\n", nil
			},
		}
		srvs, err := r.serversForDomain(context.Background(), "api.corp.internal")
		if err == nil || len(srvs) != 0 {
			t.Fatalf("expected fail-closed error on empty scutil parse, got srvs=%v err=%v", srvs, err)
		}
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsTemporary {
			t.Fatalf("expected temporary *net.DNSError, got %T %v", err, err)
		}
	})
}
