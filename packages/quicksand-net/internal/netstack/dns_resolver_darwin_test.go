//go:build darwin

package netstack

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

func TestDarwinHostResolverCoalescesConcurrentRefreshes(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32

	r := &darwinHostResolver{
		base:           net.DefaultResolver,
		resolvConfPath: filepath.Join(t.TempDir(), "resolv.conf"),
		scutilFn: func(ctx context.Context) (string, error) {
			if calls.Add(1) == 1 {
				close(started)
			}
			select {
			case <-release:
				return "resolver #1\n  nameserver[0] : 1.1.1.1\n", nil
			case <-ctx.Done():
				return "", ctx.Err()
			}
		},
	}

	// Launch a waiter that cancels mid-refresh and 7 waiters that wait for completion.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancelledErr := make(chan error, 1)
	go func() {
		_, err := r.loadResolvers(cancelCtx)
		cancelledErr <- err
	}()
	<-started

	const concurrentWaiters = 7
	var wg sync.WaitGroup
	errs := make(chan error, concurrentWaiters)
	counts := make(chan int, concurrentWaiters)
	for i := 0; i < concurrentWaiters; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tbl, err := r.loadResolvers(context.Background())
			if err != nil {
				errs <- err
				return
			}
			counts <- len(tbl)
		}()
	}

	// Cancelling one waiter must return context.Canceled without killing the shared refresh.
	time.Sleep(15 * time.Millisecond)
	cancel()
	select {
	case err := <-cancelledErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled for cancelled waiter, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("cancelled waiter blocked on inflight scutil refresh")
	}

	close(release)
	wg.Wait()
	close(errs)
	close(counts)

	for err := range errs {
		t.Fatalf("waiter failed after shared refresh: %v", err)
	}
	if len(counts) != concurrentWaiters {
		t.Fatalf("expected %d successful waiters, got %d", concurrentWaiters, len(counts))
	}
	for n := range counts {
		if n != 1 {
			t.Fatalf("expected 1 parsed resolver, got %d", n)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected concurrent refreshes to coalesce into 1 scutil call, got %d", got)
	}
}
