package netstack

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxWireCNAMEHops     = 8
	wireDNSReadLimit     = 4096
	wireDNSDefaultServer = "127.0.0.1:53"
)

// scutilResolver represents one resolver stanza from macOS `scutil --dns`.
type scutilResolver struct {
	Domain      string   // normalized domain without trailing dot; "" for unscoped default
	Nameservers []string // host:port endpoints
	Order       int
	MDNS        bool
	Index       int // declaration order tie-breaker
}

// parseScutilDNS parses the primary "DNS configuration" section of `scutil --dns`
// (stopping before the scoped-interface diagnostic section).
func parseScutilDNS(raw string) []scutilResolver {
	var out []scutilResolver
	var cur *scutilResolver
	var curNS []string
	curPort := "53"
	nextIdx := 0

	flush := func() {
		if cur == nil {
			return
		}
		for _, ns := range curNS {
			cur.Nameservers = append(cur.Nameservers, net.JoinHostPort(ns, curPort))
		}
		out = append(out, *cur)
		cur = nil
		curNS = nil
		curPort = "53"
	}

	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "DNS configuration (for scoped queries)") {
			break
		}
		if strings.HasPrefix(line, "resolver #") {
			flush()
			cur = &scutilResolver{Index: nextIdx}
			nextIdx++
			continue
		}
		if cur == nil {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch {
		case key == "domain":
			cur.Domain = normalizeDomain(val)
		case strings.HasPrefix(key, "nameserver["):
			if _, err := netip.ParseAddr(val); err == nil {
				curNS = append(curNS, val)
			}
		case key == "port":
			if p, err := strconv.Atoi(val); err == nil && p > 0 && p <= 65535 {
				curPort = strconv.Itoa(p)
			}
		case key == "order":
			if ord, err := strconv.Atoi(val); err == nil {
				cur.Order = ord
			}
		case key == "options":
			for _, tok := range strings.FieldsFunc(val, func(r rune) bool {
				return r == ' ' || r == '\t' || r == ','
			}) {
				if strings.EqualFold(tok, "mdns") {
					cur.MDNS = true
				}
			}
		}
	}
	flush()
	return out
}

// selectScutilResolvers selects upstream DNS servers for qDomain following macOS
// longest-suffix domain routing and order precedence. When a domain-scoped
// resolver matches (e.g. a VPN split-DNS domain or mDNS `.local`), it never
// falls back to unscoped default resolvers; if no unicast nameservers are
// available for the matched scope, it fails closed with an error.
func selectScutilResolvers(resolvers []scutilResolver, qDomain string) (servers []string, scoped bool, err error) {
	qDomain = normalizeDomain(qDomain)

	bestLen := 0
	var matched []scutilResolver
	for _, r := range resolvers {
		if r.Domain == "" {
			continue
		}
		if qDomain == r.Domain || strings.HasSuffix(qDomain, "."+r.Domain) {
			if len(r.Domain) > bestLen {
				bestLen = len(r.Domain)
				matched = matched[:0]
				matched = append(matched, r)
			} else if len(r.Domain) == bestLen {
				matched = append(matched, r)
			}
		}
	}

	appendUnique := func(list []scutilResolver) []string {
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].Order != list[j].Order {
				return list[i].Order < list[j].Order
			}
			return list[i].Index < list[j].Index
		})
		seen := make(map[string]struct{})
		var out []string
		for _, r := range list {
			if r.MDNS {
				continue
			}
			for _, ns := range r.Nameservers {
				if _, dup := seen[ns]; dup {
					continue
				}
				seen[ns] = struct{}{}
				out = append(out, ns)
			}
		}
		return out
	}

	if len(matched) > 0 {
		srvs := appendUnique(matched)
		if len(srvs) == 0 {
			return nil, true, fmt.Errorf("scoped resolver for %q has no unicast nameservers", matched[0].Domain)
		}
		return srvs, true, nil
	}

	var defaults []scutilResolver
	for _, r := range resolvers {
		if r.Domain == "" && !r.MDNS && len(r.Nameservers) > 0 {
			defaults = append(defaults, r)
		}
	}
	return appendUnique(defaults), false, nil
}

type resolvConf struct {
	servers []string
	useVC   bool
}

// parseResolvConfDetails extracts unique nameserver host:53 endpoints and
// resolver options (such as `options use-vc`) from resolv.conf content.
func parseResolvConfDetails(raw string) resolvConf {
	seen := make(map[string]struct{})
	var cfg resolvConf
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "nameserver":
			if _, err := netip.ParseAddr(fields[1]); err != nil {
				continue
			}
			ep := net.JoinHostPort(fields[1], "53")
			if _, dup := seen[ep]; dup {
				continue
			}
			seen[ep] = struct{}{}
			cfg.servers = append(cfg.servers, ep)
		case "options":
			for _, opt := range fields[1:] {
				if opt == "use-vc" {
					cfg.useVC = true
				}
			}
		}
	}
	return cfg
}

// parseResolvConf extracts unique nameserver host:53 endpoints from resolv.conf content.
func parseResolvConf(raw string) []string {
	return parseResolvConfDetails(raw).servers
}

func readResolvConf(path string) resolvConf {
	data, err := os.ReadFile(path)
	if err != nil {
		return resolvConf{servers: []string{wireDNSDefaultServer}}
	}
	cfg := parseResolvConfDetails(string(data))
	if len(cfg.servers) == 0 {
		cfg.servers = []string{wireDNSDefaultServer}
	}
	return cfg
}

func readResolvConfServers(path string) []string {
	return readResolvConf(path).servers
}

const (
	winDNSTypeCNAME uint16 = 5
	winDNSTypePTR   uint16 = 12
	winDNSTypeTEXT  uint16 = 16
)

// windowsDNSRecord is a platform-independent view of an Answer-section record
// returned by Win32 DnsQuery, allowing CNAME-chain TTL clamping to be tested
// on every OS.
type windowsDNSRecord struct {
	name    string
	rtype   uint16
	ttl     uint32
	cname   string
	ptr     string
	txtSegs []string
}

func resolveWindowsCNAMEChain(qname string, records []windowsDNSRecord, ans *wireDNSAnswer) (string, bool) {
	wantDomain := normalizeDomain(qname)

	type cnameHop struct {
		target string
		ttl    uint32
	}
	cnames := make(map[string]cnameHop)
	for _, rec := range records {
		if rec.rtype != winDNSTypeCNAME {
			continue
		}
		owner := normalizeDomain(rec.name)
		if owner == "" || rec.cname == "" {
			continue
		}
		if _, exists := cnames[owner]; !exists {
			cnames[owner] = cnameHop{target: rec.cname, ttl: rec.ttl}
		}
	}

	validOwners := map[string]struct{}{wantDomain: {}}
	chainOK := true
	cur := wantDomain
	for hop := 0; hop < 16; hop++ {
		nextItem, ok := cnames[cur]
		if !ok {
			break
		}
		if !ans.HasCNAMEChain || nextItem.ttl < ans.CNAMEChainTTL {
			ans.CNAMEChainTTL = nextItem.ttl
			ans.HasCNAMEChain = true
		}
		nextNorm := normalizeDomain(nextItem.target)
		if nextNorm == "" {
			chainOK = false
			break
		}
		if _, seen := validOwners[nextNorm]; seen {
			chainOK = false
			break
		}
		ans.CNAMEChain = append(ans.CNAMEChain, wireCNAMEHop{
			Owner:  toFQDNOrRoot(cur),
			Target: toFQDNOrRoot(nextNorm),
			TTL:    nextItem.ttl,
		})
		validOwners[nextNorm] = struct{}{}
		ans.TerminalCNAME = nextItem.target
		cur = nextNorm
	}
	if _, hasMore := cnames[cur]; hasMore {
		chainOK = false
	}
	if !chainOK {
		ans.CNAMEChain = nil
		return "", false
	}
	return cur, true
}

// flattenWindowsTXTRecords extracts TXT records from a Windows DnsQuery answer
// list while preserving valid CNAME chains and clamping each TXT TTL to the
// shortest CNAME hop linking qname to the terminal TXT owner name (matching
// the Unix wire path). If a TXT record's owner cannot be linked to qname
// through the returned CNAME chain (e.g. a cached flattened response without
// intermediate CNAMEs, or a broken/looped chain), its TTL is clamped to 0 and
// no synthetic CNAME chain is emitted.
func flattenWindowsTXTRecords(qname string, records []windowsDNSRecord) *wireDNSAnswer {
	ans := &wireDNSAnswer{RCode: dnsmessage.RCodeSuccess}
	terminalOwner, chainOK := resolveWindowsCNAMEChain(qname, records, ans)
	allMatchTerminal := chainOK

	for _, rec := range records {
		if rec.rtype != winDNSTypeTEXT {
			continue
		}
		segs := rec.txtSegs
		if len(segs) == 0 {
			segs = []string{""}
		}
		owner := normalizeDomain(rec.name)
		var ttl uint32
		if chainOK && owner == terminalOwner {
			ttl = clampTTLWithCNAME(rec.ttl, ans.CNAMEChainTTL, ans.HasCNAMEChain)
		} else {
			allMatchTerminal = false
		}
		ans.TXT = append(ans.TXT, segs)
		ans.TXTTTL = append(ans.TXTTTL, ttl)
	}
	if !allMatchTerminal {
		ans.CNAMEChain = nil
	}
	return ans
}

// flattenWindowsPTRRecords extracts PTR records from a Windows DnsQuery answer
// list (supporting both reverse-IP and arbitrary DNS-SD owner names) while
// preserving valid CNAME chains and clamping each PTR TTL to the shortest
// CNAME hop linking qname to the terminal owner.
func flattenWindowsPTRRecords(qname string, records []windowsDNSRecord) *wireDNSAnswer {
	ans := &wireDNSAnswer{RCode: dnsmessage.RCodeSuccess}
	terminalOwner, chainOK := resolveWindowsCNAMEChain(qname, records, ans)
	allMatchTerminal := chainOK

	for _, rec := range records {
		if rec.rtype != winDNSTypePTR || rec.ptr == "" {
			continue
		}
		owner := normalizeDomain(rec.name)
		var ttl uint32
		if chainOK && owner == terminalOwner {
			ttl = clampTTLWithCNAME(rec.ttl, ans.CNAMEChainTTL, ans.HasCNAMEChain)
		} else {
			allMatchTerminal = false
		}
		ans.PTR = append(ans.PTR, rec.ptr)
		ans.PTRTTL = append(ans.PTRTTL, ttl)
	}
	if !allMatchTerminal {
		ans.CNAMEChain = nil
	}
	return ans
}

const (
	winDNSSectionQuestion = 0
	winDNSSectionAnswer   = 1
)

// isWindowsAnswerSection reports whether a Windows DNS_RECORD.Dw flags value
// belongs to the Answer or Question section. WinDNS marks locally synthesized
// records (such as hosts-file or local PTR lookups) with DnsSectionQuestion (0)
// instead of DnsSectionAnswer (1), matching Go's net/lookup_windows.go validRecs.
func isWindowsAnswerSection(dw uint32) bool {
	section := dw & 0x3
	return section == winDNSSectionAnswer || section == winDNSSectionQuestion
}

// flattenWindowsCNAMERecords extracts the immediate CNAME hop for qname (and
// its TTL) from a Windows DnsQuery(DNS_TYPE_CNAME) result, matching Unix
// parseWireAnswer instead of collapsing multi-hop chains via net.Resolver.LookupCNAME.
func flattenWindowsCNAMERecords(qname string, records []windowsDNSRecord) *wireDNSAnswer {
	ans := &wireDNSAnswer{RCode: dnsmessage.RCodeSuccess}
	wantDomain := normalizeDomain(qname)
	for _, rec := range records {
		if rec.rtype != winDNSTypeCNAME || rec.cname == "" {
			continue
		}
		if normalizeDomain(rec.name) != wantDomain {
			continue
		}
		ans.CNAME = toFQDNOrRoot(normalizeDomain(rec.cname))
		ans.CNAMETTL = rec.ttl
		return ans
	}
	return ans
}

// errWireUnsupportedType lets a WireDNSResolver opt in for only a subset of
// record types (e.g. Windows DnsQuery TXT) and fall back to ExtendedHostResolver.
var errWireUnsupportedType = errors.New("wire DNS lookup unsupported for record type")

// wireCNAMEHop captures one CNAME record along an alias chain so negative
// responses (NXDOMAIN/NODATA) preserve the alias chain per RFC 2308 §2.1.
type wireCNAMEHop struct {
	Owner  string // FQDN with trailing dot
	Target string // FQDN with trailing dot
	TTL    uint32
}

// wireSOA captures an upstream authority-section SOA record from a negative
// response (NXDOMAIN or NOERROR/NODATA) so guest resolvers can use its
// negative-cache TTL per RFC 2308 §5.
type wireSOA struct {
	Name    string // FQDN with trailing dot
	TTL     uint32
	NS      string // FQDN with trailing dot
	MBox    string // FQDN with trailing dot
	Serial  uint32
	Refresh uint32
	Retry   uint32
	Expire  uint32
	MinTTL  uint32
}

// wireNXDOMAINError marks an authoritative wire-protocol RCodeNameError
// (NXDOMAIN), distinct from NOERROR with zero records (NODATA). It unwraps to
// *net.DNSError{IsNotFound: true} so callers expecting standard net.Resolver
// error semantics continue working identically.
type wireNXDOMAINError struct {
	name         string
	cnameChain   []wireCNAMEHop
	authoritySOA *wireSOA
}

func (e *wireNXDOMAINError) Error() string {
	return fmt.Sprintf("lookup %s: no such host", e.name)
}

func (e *wireNXDOMAINError) Unwrap() error {
	return &net.DNSError{Err: "no such host", Name: e.name, IsNotFound: true}
}

type wireDNSAnswer struct {
	RCode         dnsmessage.RCode
	TXT           [][]string
	TXTTTL        []uint32
	MX            []*net.MX
	MXTTL         []uint32
	SRV           []*net.SRV
	SRVTTL        []uint32
	NS            []*net.NS
	NSTTL         []uint32
	PTR           []string
	PTRTTL        []uint32
	CNAME         string // first CNAME target matching qname (with trailing dot), if any
	CNAMETTL      uint32
	TerminalCNAME string // final CNAME target reached in the answer chain, if any
	CNAMEChainTTL uint32 // minimum TTL along CNAME chain (used to bound records after CNAME hops)
	HasCNAMEChain bool
	CNAMEChain    []wireCNAMEHop // ordered CNAME chain starting from qname
	AuthoritySOA  *wireSOA       // upstream authority SOA for negative caching (RFC 2308 §5)
}

func clampTTLWithCNAME(ttl uint32, chainTTL uint32, hasChain bool) uint32 {
	if hasChain && chainTTL < ttl {
		return chainTTL
	}
	return ttl
}

func (a *wireDNSAnswer) count(qtype dnsmessage.Type) int {
	switch qtype {
	case dnsmessage.TypeTXT:
		return len(a.TXT)
	case dnsmessage.TypeMX:
		return len(a.MX)
	case dnsmessage.TypeSRV:
		return len(a.SRV)
	case dnsmessage.TypeNS:
		return len(a.NS)
	case dnsmessage.TypePTR:
		return len(a.PTR)
	case dnsmessage.TypeCNAME:
		if a.CNAME != "" {
			return 1
		}
		return 0
	default:
		return 0
	}
}

func toFQDNOrRoot(name string) string {
	n := normalizeDomain(name)
	if n == "" {
		return "."
	}
	return n + "."
}

func randomDNSID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err == nil {
		return binary.BigEndian.Uint16(b[:])
	}
	return uint16(time.Now().UnixNano() & 0xffff)
}

func buildWireQuery(id uint16, fqdn string, qtype dnsmessage.Type) ([]byte, error) {
	dnsName, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:               id,
		RecursionDesired: true,
	})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsName,
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		return nil, err
	}
	return b.Finish()
}

func parseWireAnswer(raw []byte, expectedID uint16, fqdn string, qtype dnsmessage.Type) (*wireDNSAnswer, bool, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return nil, false, err
	}
	if !hdr.Response || hdr.ID != expectedID {
		return nil, false, errors.New("dns response header mismatch")
	}
	q, err := p.Question()
	if err != nil {
		return nil, false, err
	}
	wantDomain := normalizeDomain(fqdn)
	if normalizeDomain(q.Name.String()) != wantDomain || q.Type != qtype || q.Class != dnsmessage.ClassINET {
		return nil, false, errors.New("dns response question mismatch")
	}
	if _, nextErr := p.Question(); !errors.Is(nextErr, dnsmessage.ErrSectionDone) {
		return nil, false, errors.New("dns response question mismatch")
	}
	if hdr.Truncated {
		return nil, true, nil
	}
	ans := &wireDNSAnswer{RCode: hdr.RCode}
	if hdr.RCode != dnsmessage.RCodeSuccess && hdr.RCode != dnsmessage.RCodeNameError {
		return ans, false, nil
	}

	type txtItem struct {
		owner string
		segs  []string
		ttl   uint32
	}
	type mxItem struct {
		owner string
		rec   *net.MX
		ttl   uint32
	}
	type srvItem struct {
		owner string
		rec   *net.SRV
		ttl   uint32
	}
	type nsItem struct {
		owner string
		rec   *net.NS
		ttl   uint32
	}
	type ptrItem struct {
		owner string
		host  string
		ttl   uint32
	}
	type cnameItem struct {
		target string
		ttl    uint32
	}

	cnames := make(map[string]cnameItem)
	var rawTXT []txtItem
	var rawMX []mxItem
	var rawSRV []srvItem
	var rawNS []nsItem
	var rawPTR []ptrItem

	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, false, err
		}
		if rh.Class != dnsmessage.ClassINET {
			if err := p.SkipAnswer(); err != nil {
				return nil, false, err
			}
			continue
		}
		owner := normalizeDomain(rh.Name.String())
		switch rh.Type {
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return nil, false, err
			}
			if _, exists := cnames[owner]; !exists {
				cnames[owner] = cnameItem{target: r.CNAME.String(), ttl: rh.TTL}
			}
		case dnsmessage.TypeTXT:
			r, err := p.TXTResource()
			if err != nil {
				return nil, false, err
			}
			segs := make([]string, len(r.TXT))
			copy(segs, r.TXT)
			rawTXT = append(rawTXT, txtItem{owner: owner, segs: segs, ttl: rh.TTL})
		case dnsmessage.TypeMX:
			r, err := p.MXResource()
			if err != nil {
				return nil, false, err
			}
			rawMX = append(rawMX, mxItem{owner: owner, rec: &net.MX{Host: r.MX.String(), Pref: r.Pref}, ttl: rh.TTL})
		case dnsmessage.TypeSRV:
			r, err := p.SRVResource()
			if err != nil {
				return nil, false, err
			}
			rawSRV = append(rawSRV, srvItem{owner: owner, rec: &net.SRV{
				Target:   r.Target.String(),
				Port:     r.Port,
				Priority: r.Priority,
				Weight:   r.Weight,
			}, ttl: rh.TTL})
		case dnsmessage.TypeNS:
			r, err := p.NSResource()
			if err != nil {
				return nil, false, err
			}
			rawNS = append(rawNS, nsItem{owner: owner, rec: &net.NS{Host: r.NS.String()}, ttl: rh.TTL})
		case dnsmessage.TypePTR:
			r, err := p.PTRResource()
			if err != nil {
				return nil, false, err
			}
			rawPTR = append(rawPTR, ptrItem{owner: owner, host: r.PTR.String(), ttl: rh.TTL})
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, false, err
			}
		}
	}

	// Preserve the first IN SOA in the authority section on a best-effort basis
	// so forwarded NXDOMAIN and NOERROR/NODATA replies retain their upstream
	// negative-cache lifetime (RFC 2308 §5) without failing already-parsed
	// answers when an authority record is malformed or truncated.
	for {
		rh, err := p.AuthorityHeader()
		if err != nil {
			break
		}
		if rh.Class == dnsmessage.ClassINET && rh.Type == dnsmessage.TypeSOA && ans.AuthoritySOA == nil {
			r, err := p.SOAResource()
			if err != nil {
				break
			}
			ans.AuthoritySOA = &wireSOA{
				Name:    rh.Name.String(),
				TTL:     rh.TTL,
				NS:      r.NS.String(),
				MBox:    r.MBox.String(),
				Serial:  r.Serial,
				Refresh: r.Refresh,
				Retry:   r.Retry,
				Expire:  r.Expire,
				MinTTL:  r.MinTTL,
			}
			continue
		}
		if err := p.SkipAuthority(); err != nil {
			break
		}
	}

	if directCNAME, ok := cnames[wantDomain]; ok {
		ans.CNAME = directCNAME.target
		ans.CNAMETTL = directCNAME.ttl
	}

	validOwners := map[string]struct{}{wantDomain: {}}
	cur := wantDomain
	for hop := 0; hop < 16; hop++ {
		nextItem, ok := cnames[cur]
		if !ok {
			break
		}
		if !ans.HasCNAMEChain || nextItem.ttl < ans.CNAMEChainTTL {
			ans.CNAMEChainTTL = nextItem.ttl
			ans.HasCNAMEChain = true
		}
		nextNorm := normalizeDomain(nextItem.target)
		if _, seen := validOwners[nextNorm]; seen {
			return nil, false, fmt.Errorf("CNAME loop detected for %s", wantDomain)
		}
		ans.CNAMEChain = append(ans.CNAMEChain, wireCNAMEHop{
			Owner:  toFQDNOrRoot(cur),
			Target: toFQDNOrRoot(nextNorm),
			TTL:    nextItem.ttl,
		})
		validOwners[nextNorm] = struct{}{}
		ans.TerminalCNAME = nextItem.target
		cur = nextNorm
	}
	if _, hasMore := cnames[cur]; hasMore {
		return nil, false, fmt.Errorf("CNAME chain too deep for %s", wantDomain)
	}
	if hdr.RCode == dnsmessage.RCodeNameError {
		return ans, false, nil
	}

	for _, item := range rawTXT {
		if item.owner == cur {
			ans.TXT = append(ans.TXT, item.segs)
			ans.TXTTTL = append(ans.TXTTTL, clampTTLWithCNAME(item.ttl, ans.CNAMEChainTTL, ans.HasCNAMEChain))
		}
	}
	for _, item := range rawMX {
		if item.owner == cur {
			ans.MX = append(ans.MX, item.rec)
			ans.MXTTL = append(ans.MXTTL, clampTTLWithCNAME(item.ttl, ans.CNAMEChainTTL, ans.HasCNAMEChain))
		}
	}
	for _, item := range rawSRV {
		if item.owner == cur {
			ans.SRV = append(ans.SRV, item.rec)
			ans.SRVTTL = append(ans.SRVTTL, clampTTLWithCNAME(item.ttl, ans.CNAMEChainTTL, ans.HasCNAMEChain))
		}
	}
	for _, item := range rawNS {
		if item.owner == cur {
			ans.NS = append(ans.NS, item.rec)
			ans.NSTTL = append(ans.NSTTL, clampTTLWithCNAME(item.ttl, ans.CNAMEChainTTL, ans.HasCNAMEChain))
		}
	}
	for _, item := range rawPTR {
		if item.owner == cur {
			ans.PTR = append(ans.PTR, item.host)
			ans.PTRTTL = append(ans.PTRTTL, clampTTLWithCNAME(item.ttl, ans.CNAMEChainTTL, ans.HasCNAMEChain))
		}
	}

	return ans, false, nil
}

func exchangeWireUDP(ctx context.Context, server string, reqID uint16, query []byte, fqdn string, qtype dnsmessage.Type) (*wireDNSAnswer, bool, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	}
	if _, err := conn.Write(query); err != nil {
		return nil, false, err
	}

	buf := make([]byte, wireDNSReadLimit)
	const maxBadUDPPackets = 8
	for bad := 0; bad < maxBadUDPPackets; {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, false, err
		}
		ans, truncated, perr := parseWireAnswer(buf[:n], reqID, fqdn, qtype)
		if perr != nil {
			if ctx.Err() != nil {
				return nil, false, ctx.Err()
			}
			bad++
			// Ignore mismatched/stray datagram until retry limit or deadline expires.
			continue
		}
		return ans, truncated, nil
	}
	return nil, false, errors.New("too many mismatched UDP DNS responses")
}

func exchangeWireTCP(ctx context.Context, server string, reqID uint16, query []byte, fqdn string, qtype dnsmessage.Type) (*wireDNSAnswer, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	}

	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
	if _, err := writeAll(conn, lenBuf[:], query); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen == 0 {
		return nil, errors.New("empty TCP DNS response")
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	ans, truncated, err := parseWireAnswer(resp, reqID, fqdn, qtype)
	if err != nil {
		return nil, err
	}
	if truncated || ans == nil {
		return nil, errors.New("truncated TCP DNS response")
	}
	return ans, nil
}

func queryWireDNSOnce(ctx context.Context, server string, fqdn string, qtype dnsmessage.Type, useVC bool) (*wireDNSAnswer, error) {
	reqID := randomDNSID()
	query, err := buildWireQuery(reqID, fqdn, qtype)
	if err != nil {
		return nil, err
	}
	if useVC {
		return exchangeWireTCP(ctx, server, reqID, query, fqdn, qtype)
	}
	ans, truncated, err := exchangeWireUDP(ctx, server, reqID, query, fqdn, qtype)
	if err != nil {
		return nil, err
	}
	if truncated {
		return exchangeWireTCP(ctx, server, reqID, query, fqdn, qtype)
	}
	if ans == nil {
		return nil, errors.New("empty UDP DNS response")
	}
	return ans, nil
}

// queryWireDNS sends a wire DNS query for (name, qtype) to servers returned by
// selectServers, falling back to TCP on truncation and following CNAME hops
// across resolvers when needed.
func queryWireDNS(
	ctx context.Context,
	selectServers func(domain string) ([]string, error),
	name string,
	qtype dnsmessage.Type,
) (*wireDNSAnswer, error) {
	return queryWireDNSWithTransport(ctx, selectServers, name, qtype, false)
}

// queryWireDNSWithTransport sends a wire DNS query using TCP directly when
// useVC is true (honoring Linux resolv.conf `options use-vc`), or UDP with TCP
// fallback on truncation otherwise.
func queryWireDNSWithTransport(
	ctx context.Context,
	selectServers func(domain string) ([]string, error),
	name string,
	qtype dnsmessage.Type,
	useVC bool,
) (*wireDNSAnswer, error) {
	curFQDN := toFQDNOrRoot(name)
	visited := map[string]struct{}{normalizeDomain(curFQDN): {}}
	var hopMinTTL uint32
	hasHopCNAME := false
	var accumulatedCNAMEs []wireCNAMEHop

	for hop := 0; hop <= maxWireCNAMEHops; hop++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		servers, err := selectServers(normalizeDomain(curFQDN))
		if err != nil {
			return nil, err
		}
		if len(servers) == 0 {
			return nil, errors.New("no DNS servers available")
		}

		var hopAns *wireDNSAnswer
		var lastErr error
		for idx, srv := range servers {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			attemptCtx := ctx
			var cancel context.CancelFunc
			if dl, ok := ctx.Deadline(); ok && len(servers)-idx > 1 {
				rem := time.Until(dl)
				if rem <= 0 {
					lastErr = context.DeadlineExceeded
					break
				}
				share := rem / time.Duration(len(servers)-idx)
				if share <= 0 {
					share = 1
				}
				attemptCtx, cancel = context.WithTimeout(ctx, share)
			}
			ans, qerr := queryWireDNSOnce(attemptCtx, srv, curFQDN, qtype, useVC)
			if cancel != nil {
				cancel()
			}
			if qerr != nil {
				lastErr = qerr
				continue
			}
			if ans.RCode == dnsmessage.RCodeNameError {
				chain := append(append([]wireCNAMEHop(nil), accumulatedCNAMEs...), ans.CNAMEChain...)
				return nil, &wireNXDOMAINError{
					name:         name,
					cnameChain:   chain,
					authoritySOA: ans.AuthoritySOA,
				}
			}
			if ans.RCode == dnsmessage.RCodeSuccess {
				hopAns = ans
				break
			}
			lastErr = fmt.Errorf("dns server %s returned %s", srv, ans.RCode)
		}
		if hopAns == nil {
			if lastErr == nil {
				lastErr = errors.New("dns query failed")
			}
			return nil, lastErr
		}
		if qtype != dnsmessage.TypeCNAME && hopAns.count(qtype) == 0 && hopAns.TerminalCNAME != "" {
			nextNorm := normalizeDomain(hopAns.TerminalCNAME)
			if _, seen := visited[nextNorm]; seen {
				return nil, fmt.Errorf("CNAME loop detected resolving %s", name)
			}
			// Only chase incomplete CNAME chains. Per RFC 2308 §2.2, a NOERROR reply
			// with a CNAME chain, no matching terminal RRset, and an authority SOA
			// covering the terminal CNAME is already a complete NODATA answer.
			if hopAns.AuthoritySOA == nil || !domainCoveredByZone(hopAns.TerminalCNAME, hopAns.AuthoritySOA.Name) {
				if hopAns.HasCNAMEChain && (!hasHopCNAME || hopAns.CNAMEChainTTL < hopMinTTL) {
					hopMinTTL = hopAns.CNAMEChainTTL
					hasHopCNAME = true
				}
				accumulatedCNAMEs = append(accumulatedCNAMEs, hopAns.CNAMEChain...)
				visited[nextNorm] = struct{}{}
				curFQDN = toFQDNOrRoot(nextNorm)
				continue
			}
		}
		if len(accumulatedCNAMEs) > 0 {
			hopAns.CNAMEChain = append(append([]wireCNAMEHop(nil), accumulatedCNAMEs...), hopAns.CNAMEChain...)
		}
		if hasHopCNAME {
			for i := range hopAns.TXTTTL {
				hopAns.TXTTTL[i] = clampTTLWithCNAME(hopAns.TXTTTL[i], hopMinTTL, true)
			}
			for i := range hopAns.MXTTL {
				hopAns.MXTTL[i] = clampTTLWithCNAME(hopAns.MXTTL[i], hopMinTTL, true)
			}
			for i := range hopAns.SRVTTL {
				hopAns.SRVTTL[i] = clampTTLWithCNAME(hopAns.SRVTTL[i], hopMinTTL, true)
			}
			for i := range hopAns.NSTTL {
				hopAns.NSTTL[i] = clampTTLWithCNAME(hopAns.NSTTL[i], hopMinTTL, true)
			}
			for i := range hopAns.PTRTTL {
				hopAns.PTRTTL[i] = clampTTLWithCNAME(hopAns.PTRTTL[i], hopMinTTL, true)
			}
		}
		if hop > 0 && hopAns.TerminalCNAME == "" {
			hopAns.TerminalCNAME = curFQDN
		}
		return hopAns, nil
	}
	return nil, fmt.Errorf("too many CNAME hops resolving %s", name)
}

// domainCoveredByZone reports whether domain lies at or beneath zone in the
// DNS hierarchy (both inputs may include trailing root dots).
func domainCoveredByZone(domain, zone string) bool {
	d := normalizeDomain(domain)
	z := normalizeDomain(zone)
	if z == "" {
		return true
	}
	return d == z || strings.HasSuffix(d, "."+z)
}

func reverseDNSName(addr string) (string, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(addr))
	if err != nil {
		return "", &net.DNSError{Err: "unrecognized address", Name: addr}
	}
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0]), nil
	}
	const hexDigits = "0123456789abcdef"
	b := ip.As16()
	var sb strings.Builder
	sb.Grow(64 + len("ip6.arpa."))
	for i := 15; i >= 0; i-- {
		sb.WriteByte(hexDigits[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hexDigits[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("ip6.arpa.")
	return sb.String(), nil
}

// runBoundedBlockingCall executes a non-cancellable blocking function (such as
// Windows syscall.DnsQuery) under a bounded semaphore permit. The permit is
// acquired respecting ctx cancellation and held until fn actually returns, so
// timed-out callers cannot pile up unbounded OS threads/goroutines.
func runBoundedBlockingCall[T any](
	ctx context.Context,
	sem chan struct{},
	fn func() (T, error),
) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return zero, ctx.Err()
	}
	type result struct {
		val T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		defer func() { <-sem }()
		v, err := fn()
		ch <- result{val: v, err: err}
	}()
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case res := <-ch:
		return res.val, res.err
	}
}
