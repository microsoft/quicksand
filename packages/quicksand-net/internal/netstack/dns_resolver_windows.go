//go:build windows

package netstack

import (
	"context"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/net/dns/dnsmessage"
)

type windowsHostResolver struct {
	*net.Resolver
	txtSem chan struct{}
}

var defaultWindowsResolver = &windowsHostResolver{
	Resolver: net.DefaultResolver,
	txtSem:   make(chan struct{}, DefaultMaxDNSWorkers),
}

func defaultHostResolver() HostResolver {
	return defaultWindowsResolver
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	const maxLen = 65535
	var buf []uint16
	for i := uintptr(0); i < maxLen; i++ {
		v := *(*uint16)(unsafe.Add(unsafe.Pointer(p), i*unsafe.Sizeof(uint16(0))))
		if v == 0 {
			break
		}
		buf = append(buf, v)
	}
	return syscall.UTF16ToString(buf)
}

const (
	// Win32 DNS error codes (winerror.h).
	dnsErrorRCodeNameError = syscall.Errno(9003)
	dnsInfoNoRecords       = syscall.Errno(9501)
)

func (r *windowsHostResolver) LookupWireNonAddress(ctx context.Context, name string, qtype dnsmessage.Type) (*wireDNSAnswer, error) {
	var winQType uint16
	switch qtype {
	case dnsmessage.TypeTXT:
		winQType = syscall.DNS_TYPE_TEXT
	case dnsmessage.TypePTR:
		winQType = syscall.DNS_TYPE_PTR
	case dnsmessage.TypeCNAME:
		winQType = syscall.DNS_TYPE_CNAME
	default:
		return nil, errWireUnsupportedType
	}
	sem := r.txtSem
	if sem == nil {
		sem = defaultWindowsResolver.txtSem
	}
	return runBoundedBlockingCall(ctx, sem, func() (*wireDNSAnswer, error) {
		var rec *syscall.DNSRecord
		err := syscall.DnsQuery(name, winQType, 0, nil, &rec, nil)
		if err != nil {
			if errno, ok := err.(syscall.Errno); ok {
				if errno == dnsInfoNoRecords {
					return &wireDNSAnswer{RCode: dnsmessage.RCodeSuccess}, nil
				}
				if errno == dnsErrorRCodeNameError {
					return nil, &wireNXDOMAINError{name: name}
				}
			}
			return nil, &net.DNSError{Err: err.Error(), Name: name}
		}
		defer syscall.DnsRecordListFree(rec, 1)

		var records []windowsDNSRecord
		for p := rec; p != nil; p = p.Next {
			// Include Answer (1) and Question (0) section records (WinDNS marks
			// locally synthesized records with DnsSectionQuestion) while
			// excluding Authority (2) and Additional (3) records.
			if !isWindowsAnswerSection(p.Dw) || (p.Dw&0x3 == winDNSSectionQuestion && p.Length == 0) {
				continue
			}
			owner := utf16PtrToString(p.Name)
			switch p.Type {
			case syscall.DNS_TYPE_CNAME:
				d := (*syscall.DNSPTRData)(unsafe.Pointer(&p.Data[0]))
				records = append(records, windowsDNSRecord{
					name:  owner,
					rtype: winDNSTypeCNAME,
					ttl:   p.Ttl,
					cname: utf16PtrToString(d.Host),
				})
			case syscall.DNS_TYPE_PTR:
				d := (*syscall.DNSPTRData)(unsafe.Pointer(&p.Data[0]))
				records = append(records, windowsDNSRecord{
					name:  owner,
					rtype: winDNSTypePTR,
					ttl:   p.Ttl,
					ptr:   utf16PtrToString(d.Host),
				})
			case syscall.DNS_TYPE_TEXT:
				d := (*syscall.DNSTXTData)(unsafe.Pointer(&p.Data[0]))
				count := int(d.StringCount)
				var segs []string
				if count <= 0 {
					segs = []string{""}
				} else {
					segs = make([]string, 0, count)
					base := unsafe.Pointer(&d.StringArray[0])
					ptrSize := unsafe.Sizeof(d.StringArray[0])
					for i := uintptr(0); i < uintptr(count); i++ {
						strPtr := *(**uint16)(unsafe.Add(base, i*ptrSize))
						segs = append(segs, utf16PtrToString(strPtr))
					}
				}
				records = append(records, windowsDNSRecord{
					name:    owner,
					rtype:   winDNSTypeTEXT,
					ttl:     p.Ttl,
					txtSegs: segs,
				})
			}
		}
		switch qtype {
		case dnsmessage.TypePTR:
			return flattenWindowsPTRRecords(name, records), nil
		case dnsmessage.TypeCNAME:
			return flattenWindowsCNAMERecords(name, records), nil
		default:
			return flattenWindowsTXTRecords(name, records), nil
		}
	})
}

func (r *windowsHostResolver) LookupTXTSegments(ctx context.Context, name string) ([][]string, error) {
	ans, err := r.LookupWireNonAddress(ctx, name, dnsmessage.TypeTXT)
	if err != nil {
		return nil, err
	}
	return ans.TXT, nil
}
