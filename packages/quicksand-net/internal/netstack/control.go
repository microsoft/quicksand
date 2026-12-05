package netstack

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	controlReadHeaderTimeout = 5 * time.Second
	controlReadTimeout       = 15 * time.Second
	controlWriteTimeout      = 15 * time.Second
	controlMaxHeaderBytes    = 64 << 10
	controlMaxSmallBodyBytes = 64 << 10
	controlMaxStateBodyBytes = MaxPolicyJSONBytes + (1 << 20)
)

// ControlServer exposes the localhost HTTP control plane for live policy,
// atomic state, forward management, QEMU peer registration, and audit events.
type ControlServer struct {
	engine   *Engine
	token    string
	listener net.Listener
	server   *http.Server
}

// StartControlServer binds the control HTTP API on listenAddr (e.g. "tcp:127.0.0.1:0").
func StartControlServer(listenAddr, token string, engine *Engine) (*ControlServer, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("control_token is required when control server is enabled")
	}
	if !strings.HasPrefix(listenAddr, "tcp:") {
		return nil, fmt.Errorf("unsupported control_listen %q (expected tcp:host:port)", listenAddr)
	}
	addr := strings.TrimPrefix(listenAddr, "tcp:")
	if err := requireLoopbackListenAddr(addr); err != nil {
		return nil, fmt.Errorf("control_listen %q: %w", listenAddr, err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen control %s: %w", addr, err)
	}

	cs := &ControlServer{
		engine:   engine,
		token:    token,
		listener: ln,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", cs.handleHealth)
	mux.HandleFunc("GET /state", cs.handleGetState)
	mux.HandleFunc("PUT /state", cs.handlePutState)
	mux.HandleFunc("GET /policy", cs.handleGetPolicy)
	mux.HandleFunc("PUT /policy", cs.handlePutPolicy)
	mux.HandleFunc("GET /forwards", cs.handleListForwards)
	mux.HandleFunc("POST /forwards", cs.handleAddForward)
	mux.HandleFunc("DELETE /forwards/{id}", cs.handleRemoveForward)
	mux.HandleFunc("GET /events", cs.handleGetEvents)
	mux.HandleFunc("PUT /qemu-peer", cs.handlePutQemuPeer)

	cs.server = &http.Server{
		Handler:           cs.authMiddleware(mux),
		ReadHeaderTimeout: controlReadHeaderTimeout,
		ReadTimeout:       controlReadTimeout,
		WriteTimeout:      controlWriteTimeout,
		MaxHeaderBytes:    controlMaxHeaderBytes,
	}

	go func() {
		_ = cs.server.Serve(ln)
	}()

	return cs, nil
}

// Addr returns the bound TCP address (e.g. "127.0.0.1:54321").
func (c *ControlServer) Addr() string {
	return c.listener.Addr().String()
}

// Close gracefully shuts down the control HTTP server.
func (c *ControlServer) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.server.Shutdown(ctx); err != nil {
		_ = c.server.Close()
		return err
	}
	return nil
}

func (c *ControlServer) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		want := "Bearer " + c.token
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (c *ControlServer) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"protocol_version": ProtocolVersion,
		"generation":       c.engine.Policy.Generation(),
	})
}

func (c *ControlServer) handleGetState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, c.engine.StateSnapshot())
}

func (c *ControlServer) handlePutState(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, controlMaxStateBodyBytes)
	var update StateUpdate
	if err := DecodeStrictJSON(r.Body, &update); err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := ValidatePolicyJSONSize(update.Policy); err != nil {
		writeJSONError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	snap, err := c.engine.ApplyState(update)
	if err != nil {
		writeEngineError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (c *ControlServer) handleGetPolicy(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, c.engine.Policy.Config())
}

func (c *ControlServer) handlePutPolicy(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxPolicyJSONBytes)
	var cfg PolicyConfig
	if err := DecodeStrictJSON(r.Body, &cfg); err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := c.engine.ApplyPolicy(cfg); err != nil {
		writeEngineError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c.engine.Policy.Config())
}

func (c *ControlServer) handleListForwards(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, c.engine.ListForwards())
}

func (c *ControlServer) handleAddForward(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, controlMaxSmallBodyBytes)
	var spec ForwardSpec
	if err := DecodeStrictJSON(r.Body, &spec); err != nil {
		writeDecodeError(w, err)
		return
	}
	added, err := c.engine.AddForward(spec)
	if err != nil {
		writeEngineError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, added)
}

func (c *ControlServer) handleRemoveForward(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing forward id")
		return
	}
	instanceID := r.URL.Query().Get("instance_id")
	var fenceEpoch uint64
	if raw := r.URL.Query().Get("fence_epoch"); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid fence_epoch parameter %q", raw))
			return
		}
		fenceEpoch = parsed
	}
	if err := c.engine.RemoveForwardFenced(id, instanceID, fenceEpoch); err != nil {
		writeEngineError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"removed": id})
}

func (c *ControlServer) handleGetEvents(w http.ResponseWriter, r *http.Request) {
	var since uint64
	if raw := r.URL.Query().Get("since"); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid since parameter %q", raw))
			return
		}
		since = parsed
	}
	writeJSON(w, http.StatusOK, c.engine.Policy.Events(since))
}

func (c *ControlServer) handlePutQemuPeer(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, controlMaxSmallBodyBytes)
	var req struct {
		PID int `json:"pid"`
	}
	if err := DecodeStrictJSON(r.Body, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	if req.PID <= 0 {
		writeJSONError(w, http.StatusBadRequest, "pid must be > 0")
		return
	}
	if c.engine.Link == nil {
		writeJSONError(w, http.StatusConflict, "qemu link not initialized")
		return
	}
	if err := c.engine.Link.AuthorizePeerPID(req.PID); err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"pid": req.PID})
}

func requireLoopbackListenAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid host:port: %w", err)
	}
	if host == "" {
		return errors.New("must specify an explicit loopback address (not wildcard)")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("must be a loopback IP literal, got %q", host)
	}
	if !ip.Unmap().IsLoopback() {
		return fmt.Errorf("refusing non-loopback listen address %q", host)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	writeJSONError(w, http.StatusBadRequest, err.Error())
}

func writeEngineError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrStalePolicyGeneration), errors.Is(err, ErrForwardIDExists):
		writeJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrStaleForwardEpoch):
		writeJSONError(w, http.StatusPreconditionFailed, err.Error())
	case errors.Is(err, ErrForwardNotFound):
		writeJSONError(w, http.StatusNotFound, err.Error())
	default:
		writeJSONError(w, http.StatusBadRequest, err.Error())
	}
}
