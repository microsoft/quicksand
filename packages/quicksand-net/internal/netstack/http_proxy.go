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

	"golang.org/x/net/http/httpguts"
)

// proxyInspectedHTTP inspects every HTTP/1.x request on guestConn (including
// keep-alive requests) using Go stdlib net/http.Server, httputil.ReverseProxy,
// and a single flow-owned *http.Transport pinned to the policy-validated target.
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

	ln := newSingleConnListener(&disconnectAwareConn{
		Conn:         guestConn,
		onDisconnect: flowCancel,
	})
	defer ln.Close()

	var upMu sync.Mutex
	var currentHost string
	var activeUpstream net.Conn
	closeUpstream := func() {
		upMu.Lock()
		c := activeUpstream
		activeUpstream = nil
		upMu.Unlock()
		if c != nil {
			_ = c.Close()
		}
	}

	http1Only := new(http.Protocols)
	http1Only.SetHTTP1(true)

	tr := &http.Transport{
		Protocols:              http1Only,
		DisableCompression:     true,
		Proxy:                  nil,
		MaxIdleConns:           1,
		MaxIdleConnsPerHost:    1,
		MaxConnsPerHost:        1,
		IdleConnTimeout:        httpKeepAliveTimeout,
		ResponseHeaderTimeout:  h.httpResponseHeaderTimeout,
		MaxResponseHeaderBytes: maxHTTPResponseHeaderBytes,
		ExpectContinueTimeout:  h.expectContinueTimeout,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			// Always dial under flowCtx (canceled on revocation or shutdown),
			// never under r.Context(), because net/http.Server cancels r.Context()
			// on guest TCP half-close (e.g. `printf ... | nc`).
			if flow.isRevoked() {
				return nil, errors.New("revoked by concurrent policy update")
			}
			upMu.Lock()
			host := currentHost
			upMu.Unlock()

			var rawConn net.Conn
			var resolvedIP netip.Addr
			var dialReason string
			var err error
			if expectedDomain != "" {
				rawConn, resolvedIP, dialReason, err = h.dialDomainSafe(
					flowCtx, flow, "tcp", expectedDomain, dstPort, true, host,
				)
			} else {
				resolvedIP = directIP
				rawConn, _, dialReason, err = h.dialTCPTarget(
					flowCtx, flow, "", directIP, false, dstPort, true, host,
				)
			}
			if err != nil {
				if flow.isRevoked() {
					dialReason = "revoked by concurrent policy update"
				} else if flowCtx.Err() != nil {
					dialReason = "guest disconnected"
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

			upMu.Lock()
			if flow.isRevoked() {
				upMu.Unlock()
				_ = rawConn.Close()
				return nil, errors.New("revoked by concurrent policy update")
			}
			prev := activeUpstream
			activeUpstream = rawConn
			upMu.Unlock()
			if prev != nil {
				_ = prev.Close()
			}

			if !flow.setUpstream(rawConn, resolvedIP) || !h.isFlowAllowed(flow) {
				closeUpstream()
				return nil, errors.New("revoked by concurrent policy update")
			}
			return rawConn, nil
		},
	}
	defer func() {
		closeUpstream()
		tr.CloseIdleConnections()
	}()

	// Closing flowCtx (on live policy revocation or engine shutdown) tears down
	// the single-connection listener and any idle/active upstream connection.
	go func() {
		<-flowCtx.Done()
		ln.Close()
		closeUpstream()
		tr.CloseIdleConnections()
	}()

	portStr := strconv.Itoa(int(dstPort))
	auditTarget := expectedDomain
	if auditTarget == "" {
		auditTarget = directIP.String()
	}
	transportHost := net.JoinHostPort(auditTarget, portStr)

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
			tr.CloseIdleConnections()
			w.Header().Set("Connection", "close")
			http.Error(w, "Forbidden", http.StatusForbidden)
			_ = http.NewResponseController(w).Flush()
		}

		// Reject tunneling / protocol upgrades so inspected HTTP cannot switch to
		// an uninspected raw stream (CONNECT, WebSocket, h2c Upgrade).
		if r.Method == http.MethodConnect {
			deny(auditTarget, "HTTP CONNECT method rejected while inspect_sni is enabled")
			return
		}
		if r.Header.Get("Upgrade") != "" || httpguts.HeaderValuesContainsToken(r.Header["Connection"], "upgrade") {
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
			ipDec := h.policy.EvaluateIP(directIP, "tcp", dstPort)
			if !ipDec.Allowed {
				deny(directIP.String(), ipDec.Reason)
				return
			}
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

		upMu.Lock()
		currentHost = host
		upMu.Unlock()

		proxy := &httputil.ReverseProxy{
			FlushInterval: -1,
			ErrorLog:      log.New(io.Discard, "", 0),
			Transport: roundTripperFunc(func(outReq *http.Request) (*http.Response, error) {
				if flow.isRevoked() || !h.isFlowAllowed(flow) {
					return nil, errors.New("flow revoked")
				}
				return tr.RoundTrip(outReq)
			}),
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.Out.URL.Scheme = "http"
				pr.Out.URL.Host = transportHost
				pr.Out.Host = pr.In.Host
				// Prevent net/http from injecting Go-http-client/1.1 when the guest omitted User-Agent.
				if _, hasUA := pr.In.Header["User-Agent"]; !hasUA {
					pr.Out.Header.Set("User-Agent", "")
				}
			},
			ModifyResponse: func(resp *http.Response) error {
				if resp.StatusCode == http.StatusSwitchingProtocols {
					h.policy.RecordEvent(NetworkEvent{
						Direction: "egress",
						Protocol:  "tcp",
						Target:    host,
						Port:      dstPort,
						Allowed:   false,
						Reason:    "upstream 101 Switching Protocols rejected while inspect_sni is enabled",
					})
					closeUpstream()
					tr.CloseIdleConnections()
					return errors.New("upstream 101 Switching Protocols rejected while inspect_sni is enabled")
				}
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    host,
					Port:      dstPort,
					Allowed:   true,
					Reason:    "HTTP Host inspected and allowed",
				})
				return nil
			},
			ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
				closeUpstream()
				tr.CloseIdleConnections()
				if flow.isRevoked() {
					flow.closeFlow()
					return
				}
				rw.Header().Set("Connection", "close")
				http.Error(rw, "Bad Gateway", http.StatusBadGateway)
			},
		}
		proxy.ServeHTTP(w, r.WithContext(flowCtx))
	})

	srv := &http.Server{
		Handler:                      handler,
		Protocols:                    http1Only,
		MaxHeaderBytes:               maxHTTPRequestHeaderBytes,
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

// disconnectAwareConn cancels flowCtx immediately when the guest resets or
// drops the connection (non-EOF, non-timeout Read error or any Write error),
// while preserving clean TCP half-closes (io.EOF, e.g. `printf ... | nc`) so
// the upstream HTTP response still finishes normally.
type disconnectAwareConn struct {
	net.Conn
	onDisconnect func()
}

func (c *disconnectAwareConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			c.onDisconnect()
		}
	}
	return n, err
}

func (c *disconnectAwareConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		c.onDisconnect()
	}
	return n, err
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
