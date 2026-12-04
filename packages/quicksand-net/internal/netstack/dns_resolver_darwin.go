//go:build darwin

package netstack

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	scutilCacheTTL       = 5 * time.Second
	scutilRefreshTimeout = 5 * time.Second
)

type scutilRefreshCall struct {
	done  chan struct{}
	table []scutilResolver
	err   error
}

type darwinHostResolver struct {
	base           *net.Resolver
	scutilFn       func(ctx context.Context) (string, error)
	resolvConfPath string

	mu          sync.Mutex
	cachedAt    time.Time
	cachedTable []scutilResolver
	inflight    *scutilRefreshCall
}

var defaultDarwinResolver = &darwinHostResolver{
	base:           net.DefaultResolver,
	resolvConfPath: "/etc/resolv.conf",
	scutilFn: func(ctx context.Context) (string, error) {
		out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--dns").Output()
		if err != nil {
			return "", err
		}
		return string(out), nil
	},
}

func defaultHostResolver() HostResolver {
	return defaultDarwinResolver
}

func (r *darwinHostResolver) loadResolvers(ctx context.Context) ([]scutilResolver, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	r.mu.Lock()
	if len(r.cachedTable) > 0 && time.Since(r.cachedAt) < scutilCacheTTL {
		tbl := r.cachedTable
		r.mu.Unlock()
		return tbl, nil
	}
	call := r.inflight
	if call == nil {
		call = &scutilRefreshCall{done: make(chan struct{})}
		r.inflight = call
		r.mu.Unlock()

		go func() {
			refreshCtx, cancel := context.WithTimeout(context.Background(), scutilRefreshTimeout)
			raw, err := r.scutilFn(refreshCtx)
			cancel()

			var parsed []scutilResolver
			if err == nil {
				parsed = parseScutilDNS(raw)
			}

			r.mu.Lock()
			if err == nil && len(parsed) > 0 {
				r.cachedTable = parsed
				r.cachedAt = time.Now()
			}
			call.table = parsed
			call.err = err
			if r.inflight == call {
				r.inflight = nil
			}
			close(call.done)
			r.mu.Unlock()
		}()
	} else {
		r.mu.Unlock()
	}

	select {
	case <-call.done:
		return call.table, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *darwinHostResolver) serversForDomain(ctx context.Context, domain string) ([]string, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	resolvers, err := r.loadResolvers(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		// Fail closed when scutil --dns fails: falling back to /etc/resolv.conf
		// could bypass macOS domain-scoped VPN split-DNS or mDNS resolvers.
		return nil, &net.DNSError{
			Err:         "scutil --dns failed: " + err.Error(),
			Name:        domain,
			IsTemporary: true,
		}
	}
	if len(resolvers) == 0 {
		return nil, &net.DNSError{
			Err:         "scutil --dns returned no resolvers",
			Name:        domain,
			IsTemporary: true,
		}
	}
	srvs, scoped, serr := selectScutilResolvers(resolvers, domain)
	if scoped {
		// Matched a domain-scoped macOS resolver (VPN split-DNS or mDNS):
		// fail closed on error; never leak queries to /etc/resolv.conf.
		return srvs, serr
	}
	if len(srvs) > 0 {
		return srvs, nil
	}
	// A valid scutil table proved no domain-scoped resolver matched this name,
	// and had no unscoped nameservers; /etc/resolv.conf is safe as fallback.
	return readResolvConfServers(r.resolvConfPath), nil
}

func (r *darwinHostResolver) LookupWireNonAddress(ctx context.Context, name string, qtype dnsmessage.Type) (*wireDNSAnswer, error) {
	return queryWireDNS(ctx, func(dom string) ([]string, error) {
		return r.serversForDomain(ctx, dom)
	}, name, qtype)
}

func (r *darwinHostResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return r.base.LookupIPAddr(ctx, host)
}

func (r *darwinHostResolver) LookupTXTSegments(ctx context.Context, name string) ([][]string, error) {
	ans, err := queryWireDNS(ctx, func(dom string) ([]string, error) {
		return r.serversForDomain(ctx, dom)
	}, name, dnsmessage.TypeTXT)
	if err != nil {
		return nil, err
	}
	return ans.TXT, nil
}

func (r *darwinHostResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	segsList, err := r.LookupTXTSegments(ctx, name)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(segsList))
	for i, segs := range segsList {
		out[i] = strings.Join(segs, "")
	}
	return out, nil
}

func (r *darwinHostResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	ans, err := queryWireDNS(ctx, func(dom string) ([]string, error) {
		return r.serversForDomain(ctx, dom)
	}, name, dnsmessage.TypeMX)
	if err != nil {
		return nil, err
	}
	return ans.MX, nil
}

func (r *darwinHostResolver) LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
	target := name
	if service != "" && proto != "" {
		target = "_" + service + "._" + proto + "." + strings.TrimPrefix(name, ".")
	}
	ans, err := queryWireDNS(ctx, func(dom string) ([]string, error) {
		return r.serversForDomain(ctx, dom)
	}, target, dnsmessage.TypeSRV)
	if err != nil {
		return "", nil, err
	}
	cname := ans.TerminalCNAME
	if cname == "" {
		cname = toFQDNOrRoot(target)
	}
	return cname, ans.SRV, nil
}

func (r *darwinHostResolver) LookupNS(ctx context.Context, name string) ([]*net.NS, error) {
	ans, err := queryWireDNS(ctx, func(dom string) ([]string, error) {
		return r.serversForDomain(ctx, dom)
	}, name, dnsmessage.TypeNS)
	if err != nil {
		return nil, err
	}
	return ans.NS, nil
}

func (r *darwinHostResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	ans, err := queryWireDNS(ctx, func(dom string) ([]string, error) {
		return r.serversForDomain(ctx, dom)
	}, host, dnsmessage.TypeCNAME)
	if err != nil {
		return "", err
	}
	if ans.CNAME != "" {
		return ans.CNAME, nil
	}
	return toFQDNOrRoot(host), nil
}

func (r *darwinHostResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	arpa, err := reverseDNSName(addr)
	if err != nil {
		return nil, err
	}
	ans, err := queryWireDNS(ctx, func(dom string) ([]string, error) {
		return r.serversForDomain(ctx, dom)
	}, arpa, dnsmessage.TypePTR)
	if err != nil {
		return nil, err
	}
	return ans.PTR, nil
}
