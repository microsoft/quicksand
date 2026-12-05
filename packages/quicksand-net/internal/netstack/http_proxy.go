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
	"sync/atomic"
	"time"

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
		writeIdle:    h.httpBodyIdleTimeout,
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
			if h.httpBodyIdleTimeout > 0 {
				return &writeIdleTimeoutConn{Conn: rawConn, idle: h.httpBodyIdleTimeout}, nil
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
		var terminalResp atomic.Bool
		defer func() {
			if terminalResp.Load() {
				_ = http.NewResponseController(w).SetReadDeadline(time.Now())
			}
		}()

		deny := func(target, reason string) {
			terminalResp.Store(true)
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
			rc := http.NewResponseController(w)
			_ = rc.Flush()
			_ = rc.SetReadDeadline(time.Now())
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

		var bodyReader *idleBodyReader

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
				if h.httpBodyIdleTimeout > 0 && resp.Body != nil && resp.Body != http.NoBody && resp.ContentLength != 0 {
					upMu.Lock()
					upConn := activeUpstream
					upMu.Unlock()
					if upConn != nil {
						resp.Body = &idleRespBody{
							ReadCloser: resp.Body,
							conn:       upConn,
							idle:       h.httpBodyIdleTimeout,
						}
					}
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
				terminalResp.Store(true)
				if bodyReader != nil {
					bodyReader.aborted.Store(true)
				}
				closeUpstream()
				tr.CloseIdleConnections()
				if flow.isRevoked() {
					flow.closeFlow()
					return
				}
				rw.Header().Set("Connection", "close")
				http.Error(rw, "Bad Gateway", http.StatusBadGateway)
				rc := http.NewResponseController(rw)
				_ = rc.Flush()
				_ = rc.SetReadDeadline(time.Now())
			},
		}
		// Bound stalled guest request body uploads without interfering with
		// bodyless streaming downloads or keep-alive idle periods.
		if h.httpBodyIdleTimeout > 0 && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
			rc := http.NewResponseController(w)
			bodyReader = &idleBodyReader{
				ReadCloser: r.Body,
				rc:         rc,
				idle:       h.httpBodyIdleTimeout,
				onAbort:    flow.closeFlow,
				isTerminal: terminalResp.Load,
			}
			r.Body = bodyReader
			defer func() {
				if !bodyReader.aborted.Load() && !terminalResp.Load() {
					if bodyReader.eof.Load() {
						_ = rc.SetReadDeadline(time.Time{})
					} else {
						_ = rc.SetReadDeadline(time.Now().Add(h.httpBodyIdleTimeout))
					}
				}
			}()
		}
		// Preserve http.ServerContextKey (required so ReverseProxy aborts truncated
		// responses with http.ErrAbortHandler instead of writing a clean chunked EOF)
		// while detaching from net/http's guest-EOF half-close cancellation and
		// propagating flowCtx cancellation (revocation, shutdown, guest RST).
		proxyCtx, proxyCancel := context.WithCancel(context.WithoutCancel(r.Context()))
		defer proxyCancel()
		stopWatch := context.AfterFunc(flowCtx, proxyCancel)
		defer stopWatch()
		proxy.ServeHTTP(w, r.WithContext(proxyCtx))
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
	writeIdle    time.Duration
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
	if c.writeIdle > 0 {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.writeIdle))
	}
	n, err := c.Conn.Write(p)
	if err != nil {
		c.onDisconnect()
	}
	return n, err
}

// writeIdleTimeoutConn applies a rolling per-Write inactivity deadline to an
// upstream HTTP socket so stalled request writes terminate promptly without
// interfering with Transport.ResponseHeaderTimeout or keep-alive idle reads.
type writeIdleTimeoutConn struct {
	net.Conn
	idle time.Duration
}

func (c *writeIdleTimeoutConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.idle))
	return c.Conn.Write(p)
}

// idleRespBody applies a rolling per-Read inactivity deadline ONLY while
// reading an upstream HTTP response body, clearing the read deadline on each
// completed Read or EOF so reused keep-alive sockets and slow uploads are
// never affected.
type idleRespBody struct {
	io.ReadCloser
	conn net.Conn
	idle time.Duration
	done atomic.Bool
}

func (b *idleRespBody) Read(p []byte) (int, error) {
	if b.done.Load() {
		return b.ReadCloser.Read(p)
	}
	_ = b.conn.SetReadDeadline(time.Now().Add(b.idle))
	n, err := b.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) {
		b.done.Store(true)
		_ = b.conn.SetReadDeadline(time.Time{})
	} else if err == nil {
		_ = b.conn.SetReadDeadline(time.Time{})
	}
	return n, err
}

func (b *idleRespBody) Close() error {
	wasDone := b.done.Swap(true)
	err := b.ReadCloser.Close()
	if !wasDone && err == nil {
		_ = b.conn.SetReadDeadline(time.Time{})
	}
	return err
}

// idleBodyReader refreshes the guest socket read deadline before each request
// body Read/Close so stalled uploads abort immediately without blocking
// net/http's post-handler body drain, while clearing the deadline after EOF.
type idleBodyReader struct {
	io.ReadCloser
	rc         *http.ResponseController
	idle       time.Duration
	onAbort    func()
	isTerminal func() bool
	aborted    atomic.Bool
	eof        atomic.Bool
}

func (r *idleBodyReader) Read(p []byte) (int, error) {
	_ = r.rc.SetReadDeadline(time.Now().Add(r.idle))
	n, err := r.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) {
		r.eof.Store(true)
		if r.isTerminal == nil || !r.isTerminal() {
			_ = r.rc.SetReadDeadline(time.Time{})
		}
	} else if err != nil {
		r.aborted.Store(true)
		if r.onAbort != nil {
			r.onAbort()
		}
	}
	return n, err
}

func (r *idleBodyReader) Close() error {
	// net/http.Server.finishRequest owns closing the underlying server request body.
	// Returning nil here prevents http.Transport's defer req.closeBody() from draining
	// unread request bytes (and blocking/aborting) before ReverseProxy.ErrorHandler
	// can flush a 502 response on upstream dial failure.
	return nil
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
