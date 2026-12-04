//go:build unix && !darwin

package netstack

import (
	"context"
	"net"

	"golang.org/x/net/dns/dnsmessage"
)

type unixHostResolver struct {
	*net.Resolver
	resolvConfPath string
}

var defaultUnixResolver = &unixHostResolver{
	Resolver:       net.DefaultResolver,
	resolvConfPath: "/etc/resolv.conf",
}

func defaultHostResolver() HostResolver {
	return defaultUnixResolver
}

func (r *unixHostResolver) LookupWireNonAddress(ctx context.Context, name string, qtype dnsmessage.Type) (*wireDNSAnswer, error) {
	cfg := readResolvConf(r.resolvConfPath)
	return queryWireDNSWithTransport(ctx, func(string) ([]string, error) {
		return cfg.servers, nil
	}, name, qtype, cfg.useVC)
}

func (r *unixHostResolver) LookupTXTSegments(ctx context.Context, name string) ([][]string, error) {
	ans, err := r.LookupWireNonAddress(ctx, name, dnsmessage.TypeTXT)
	if err != nil {
		return nil, err
	}
	return ans.TXT, nil
}
