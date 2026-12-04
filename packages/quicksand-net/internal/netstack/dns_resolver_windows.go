//go:build windows

package netstack

import (
	"context"
	"net"
	"syscall"
	"unsafe"
)

type windowsHostResolver struct {
	*net.Resolver
}

var defaultWindowsResolver = &windowsHostResolver{Resolver: net.DefaultResolver}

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

func (r *windowsHostResolver) LookupTXTSegments(ctx context.Context, name string) ([][]string, error) {
	type result struct {
		txts [][]string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		var rec *syscall.DNSRecord
		err := syscall.DnsQuery(name, syscall.DNS_TYPE_TEXT, 0, nil, &rec, nil)
		if err != nil {
			if errno, ok := err.(syscall.Errno); ok {
				if errno == dnsInfoNoRecords {
					ch <- result{txts: nil, err: nil}
					return
				}
				if errno == dnsErrorRCodeNameError {
					ch <- result{err: &net.DNSError{Err: err.Error(), Name: name, IsNotFound: true}}
					return
				}
			}
			ch <- result{err: &net.DNSError{Err: err.Error(), Name: name}}
			return
		}
		defer syscall.DnsRecordListFree(rec, 1)

		var out [][]string
		for p := rec; p != nil; p = p.Next {
			// Only include Answer-section TXT records (DNSREC_ANSWER == 1).
			if p.Type != syscall.DNS_TYPE_TEXT || p.Dw&0x3 != 1 {
				continue
			}
			d := (*syscall.DNSTXTData)(unsafe.Pointer(&p.Data[0]))
			count := int(d.StringCount)
			if count <= 0 {
				out = append(out, []string{""})
				continue
			}
			segs := make([]string, 0, count)
			base := unsafe.Pointer(&d.StringArray[0])
			ptrSize := unsafe.Sizeof(d.StringArray[0])
			for i := uintptr(0); i < uintptr(count); i++ {
				strPtr := *(**uint16)(unsafe.Add(base, i*ptrSize))
				segs = append(segs, utf16PtrToString(strPtr))
			}
			out = append(out, segs)
		}
		ch <- result{txts: out}
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		return res.txts, res.err
	}
}
