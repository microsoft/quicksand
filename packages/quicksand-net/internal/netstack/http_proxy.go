package netstack

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

// proxyInspectedHTTP inspects every HTTP/1.x request on guestConn (including
// keep-alive requests) using Go stdlib net/http.Server, httputil.ReverseProxy,
// and a single flow-owned (*http.Transport).NewClientConn pinned to the
// policy-validated upstream IP.
func (h *EgressHandler) proxyInspectedHTTP(
	guestConn net.Conn,
	expectedDomain string,
	directIP netip.Addr,
	dstPort uint16,
) {
	flowCtx, flowCancel := context.WithCancel(h.baseCtx)
	defer flowCancel()

	flow := &activeFlow{
		proto:       "tcp",
		domain:      expectedDomain,
		port:        dstPort,
		inspected:   true,
		httpKeepAlv: true,
		dstIP:       directIP,
		cancel:      flowCancel,
	}
	flow.attachConn(guestConn)
	if !h.registerFlow(flow) {
		return
	}
	defer h.unregisterFlow(flow)
	defer flow.closeFlow()

	ln := newSingleConnListener(guestConn)
	defer ln.Close()

	// Closing flowCtx (on live policy revocation or engine shutdown) tears down
	// the single-connection listener and upstream client conn immediately.
	go func() {
		<-flowCtx.Done()
		ln.Close()
	}()

	var upMu sync.Mutex
	var upCC *http.ClientConn
	closeUpstream := func() {
		upMu.Lock()
		cc := upCC
		upCC = nil
		upMu.Unlock()
		if cc != nil {
			_ = cc.Close()
		}
	}
	defer closeUpstream()

	http1Only := new(http.Protocols)
	http1Only.SetHTTP1(true)

	ensureClientConn := func(reqCtx context.Context, host string) (*http.ClientConn, error) {
		upMu.Lock()
		if upCC != nil && upCC.Err() == nil && upCC.Available() > 0 {
			cc := upCC
			upMu.Unlock()
			return cc, nil
		}
		stale := upCC
		upCC = nil
		upMu.Unlock()
		if stale != nil {
			_ = stale.Close()
		}

		var resolvedIP netip.Addr
		var rawConn net.Conn
		var dialReason string
		var err error
		if expectedDomain != "" {
			rawConn, resolvedIP, dialReason, err = h.dialDomainSafe(
				flowCtx, flow, "tcp", expectedDomain, dstPort, true, host,
			)
		} else {
			resolvedIP = directIP
			attemptCtx, cancelAttempt := context.WithTimeout(reqCtx, h.upstreamDialTimeout)
			rawConn, err = h.dialCtx(attemptCtx, "tcp", net.JoinHostPort(directIP.String(), strconv.Itoa(int(dstPort))))
			cancelAttempt()
			if err != nil {
				dialReason = fmt.Sprintf("dial failed: %v", err)
			}
		}
		if err != nil {
			if flowCtx.Err() != nil {
				dialReason = "revoked by concurrent policy update"
			}
			target := expectedDomain
			if target == "" {
				target = directIP.String()
			}
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    target,
				Port:      dstPort,
				Allowed:   false,
				Reason:    dialReason,
			})
			return nil, err
		}

		var dialOnce sync.Once
		tr := &http.Transport{
			Protocols:             http1Only,
			DisableCompression:    true,
			Proxy:                 nil,
			ExpectContinueTimeout: h.expectContinueTimeout,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				var c net.Conn
				dialOnce.Do(func() { c = rawConn })
				if c == nil {
					return nil, errors.New("single-use upstream connection already consumed")
				}
				return c, nil
			},
		}
		cc, err := tr.NewClientConn(reqCtx, "http", net.JoinHostPort(resolvedIP.String(), strconv.Itoa(int(dstPort))))
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		if !flow.attachUpstream(cc, resolvedIP) || !h.isFlowAllowed(flow) {
			_ = cc.Close()
			return nil, errors.New("revoked by concurrent policy update")
		}

		upMu.Lock()
		if flow.isRevoked() {
			upMu.Unlock()
			_ = cc.Close()
			return nil, errors.New("revoked by concurrent policy update")
		}
		upCC = cc
		upMu.Unlock()
		return cc, nil
	}

	portStr := strconv.Itoa(int(dstPort))

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deny := func(target, reason string) {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    target,
				Port:      dstPort,
				Allowed:   false,
				Reason:    reason,
			})
			closeUpstream()
			w.Header().Set("Connection", "close")
			http.Error(w, "Forbidden", http.StatusForbidden)
			flow.closeFlow()
		}

		auditTarget := expectedDomain
		if auditTarget == "" {
			auditTarget = directIP.String()
		}

		// Reject tunneling / protocol upgrades so inspected HTTP cannot switch to
		// an uninspected raw stream (CONNECT, WebSocket, h2c Upgrade).
		if r.Method == http.MethodConnect {
			deny(auditTarget, "HTTP CONNECT method rejected while inspect_sni is enabled")
			return
		}
		if r.Header.Get("Upgrade") != "" || hasHeaderToken(r.Header["Connection"], "upgrade") {
			deny(auditTarget, "HTTP protocol Upgrade rejected while inspect_sni is enabled")
			return
		}
		if r.URL.Scheme != "" && !strings.EqualFold(r.URL.Scheme, "http") {
			deny(auditTarget, fmt.Sprintf("non-http request scheme %q rejected", r.URL.Scheme))
			return
		}
		if r.URL.User != nil {
			deny(auditTarget, "HTTP request userinfo rejected")
			return
		}

		host, hostPort, err := parseAuthorityHost(r.Host)
		if err != nil {
			deny(auditTarget, fmt.Sprintf("HTTP Host inspection failed closed: %v", err))
			return
		}
		if hostPort != "" && hostPort != portStr {
			deny(host, fmt.Sprintf("HTTP Host port mismatch: got %s, expected %s", hostPort, portStr))
			return
		}

		if expectedDomain != "" {
			if host != expectedDomain {
				deny(host, fmt.Sprintf("HTTP Host mismatch: got %q, expected %q", host, expectedDomain))
				return
			}
			flow.setL7Host(host)
			if !h.isFlowAllowed(flow) {
				deny(host, "revoked by concurrent policy update")
				return
			}
		} else {
			l7Dec := h.policy.EvaluateDirectIPWithHost(directIP, host, "tcp", dstPort)
			if !l7Dec.Allowed {
				deny(host, fmt.Sprintf("direct-IP HTTP Host denied (%s): %s", host, l7Dec.Reason))
				return
			}
			flow.setL7Host(host)
			if !h.isFlowAllowed(flow) {
				deny(host, "revoked by concurrent policy update")
				return
			}
		}

		cc, err := ensureClientConn(r.Context(), host)
		if err != nil {
			if flow.isRevoked() {
				flow.closeFlow()
				return
			}
			w.Header().Set("Connection", "close")
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}

		// Record allowed audit event for this request.
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    host,
			Port:      dstPort,
			Allowed:   true,
			Reason:    "HTTP Host inspected and allowed",
		})

		proxy := &httputil.ReverseProxy{
			FlushInterval: -1,
			ErrorLog:      log.New(io.Discard, "", 0),
			Transport: roundTripperFunc(func(outReq *http.Request) (*http.Response, error) {
				if flow.isRevoked() {
					return nil, errors.New("flow revoked")
				}
				return cc.RoundTrip(outReq)
			}),
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.Out.URL.Scheme = "http"
				pr.Out.URL.Host = pr.In.Host
				pr.Out.Host = pr.In.Host
				// Prevent net/http from injecting Go-http-client/1.1 when the guest omitted User-Agent.
				if _, hasUA := pr.In.Header["User-Agent"]; !hasUA {
					pr.Out.Header.Set("User-Agent", "")
				}
			},
			ModifyResponse: func(resp *http.Response) error {
				if resp.StatusCode == http.StatusSwitchingProtocols {
					closeUpstream()
					return errors.New("upstream 101 Switching Protocols rejected while inspect_sni is enabled")
				}
				return nil
			},
			ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
				closeUpstream()
				if flow.isRevoked() {
					flow.closeFlow()
					return
				}
				rw.Header().Set("Connection", "close")
				http.Error(rw, "Bad Gateway", http.StatusBadGateway)
			},
		}
		proxy.ServeHTTP(w, r)
	})

	srv := &http.Server{
		Handler:                      handler,
		Protocols:                    http1Only,
		MaxHeaderBytes:               maxHTTPResponseHeaderBytes,
		ReadHeaderTimeout:            inspectReadTimeout,
		IdleTimeout:                  httpKeepAliveTimeout,
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     log.New(io.Discard, "", 0),
		BaseContext:                  func(net.Listener) context.Context { return flowCtx },
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				ln.Close()
			}
		},
	}
	_ = srv.Serve(ln)
}

func hasHeaderToken(values []string, token string) bool {
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// singleConnListener yields one pre-accepted net.Conn to http.Server.Serve and
// then blocks until Close is called.
type singleConnListener struct {
	conn   net.Conn
	addr   net.Addr
	once   sync.Once
	closed chan struct{}
	yield  chan net.Conn
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	ch := make(chan net.Conn, 1)
	ch <- conn
	return &singleConnListener{
		conn:   conn,
		addr:   conn.LocalAddr(),
		closed: make(chan struct{}),
		yield:  ch,
	}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.yield:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *singleConnListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	if l.addr != nil {
		return l.addr
	}
	return &net.TCPAddr{}
}
