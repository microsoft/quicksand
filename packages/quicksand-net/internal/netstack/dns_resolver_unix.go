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

func (r *unixHostResolver) LookupTXTSegments(ctx context.Context, name string) ([][]string, error) {
	servers := readResolvConfServers(r.resolvConfPath)
	ans, err := queryWireDNS(ctx, func(string) ([]string, error) {
		return servers, nil
	}, name, dnsmessage.TypeTXT)
	if err != nil {
		return nil, err
	}
	return ans.TXT, nil
}
