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

const maxControlBodyBytes = 1 << 20 // 1 MiB

// ControlServer exposes an authenticated loopback HTTP JSON API for runtime
// policy updates, dynamic ingress management, and audit event retrieval.
type ControlServer struct {
	listener        net.Listener
	server          *http.Server
	token           string
	policy          *PolicyEngine
	ingress         *IngressManager
	link            *QemuStreamLink
	onPolicyUpdated func()
}

// StartControlServer binds a loopback TCP listener and starts serving control requests.
// Refuses to start without a non-empty bearer token or on a non-loopback address.
func StartControlServer(
	listenSpec string,
	token string,
	policy *PolicyEngine,
	ingress *IngressManager,
	link *QemuStreamLink,
	onPolicyUpdated func(),
) (*ControlServer, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("control_token must be non-empty (refusing to start unauthenticated control server)")
	}
	addr := strings.TrimPrefix(listenSpec, "tcp:")
	if err := requireLoopbackListenAddr(addr); err != nil {
		return nil, fmt.Errorf("control_listen %q: %w", listenSpec, err)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen control %s: %w", addr, err)
	}

	cs := &ControlServer{
		listener:        ln,
		token:           token,
		policy:          policy,
		ingress:         ingress,
		link:            link,
		onPolicyUpdated: onPolicyUpdated,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", cs.withAuth(cs.handleHealth))
	mux.HandleFunc("/policy", cs.withAuth(cs.handlePolicy))
	mux.HandleFunc("/qemu-peer", cs.withAuth(cs.handleQemuPeer))
	mux.HandleFunc("/ingress", cs.withAuth(cs.handleIngress))
	mux.HandleFunc("/ingress/", cs.withAuth(cs.handleIngressByID))
	mux.HandleFunc("/events", cs.withAuth(cs.handleEvents))

	cs.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       5 * time.Second,
	}
	cs.server.SetKeepAlivesEnabled(false)
	go func() {
		_ = cs.server.Serve(ln)
	}()
	return cs, nil
}

func requireLoopbackListenAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid host:port: %w", err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("must bind to a loopback IP (127.0.0.1 or ::1), got %q", host)
	}
	return nil
}

// Addr returns the bound TCP address (e.g. "127.0.0.1:54321").
func (c *ControlServer) Addr() string {
	return c.listener.Addr().String()
}

// Close gracefully shuts down the control HTTP server.
func (c *ControlServer) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return c.server.Shutdown(ctx)
}

func (c *ControlServer) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(c.token)) != 1 {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

func (c *ControlServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "ok",
		"policy_generation": c.policy.Generation(),
	})
}

func (c *ControlServer) handlePolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"generation": c.policy.Generation(),
		})
	case http.MethodPut:
		var cfg PolicyConfig
		limited := http.MaxBytesReader(w, r.Body, MaxPolicyJSONBytes)
		if err := DecodeStrictJSON(limited, &cfg); err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("policy exceeds maximum size of %d bytes", MaxPolicyJSONBytes))
				return
			}
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
			return
		}
		if r.Context().Err() != nil {
			return
		}
		if err := ValidatePolicyJSONSize(cfg); err != nil {
			writeJSONError(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
		if err := c.policy.Update(cfg); err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, ErrStalePolicyGeneration) {
				status = http.StatusConflict
			}
			writeJSONError(w, status, err.Error())
			return
		}
		if c.onPolicyUpdated != nil {
			c.onPolicyUpdated()
		}
		gen := cfg.Generation
		if gen == 0 {
			gen = c.policy.Generation()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":     "updated",
			"generation": gen,
		})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "expected GET or PUT")
	}
}

func (c *ControlServer) handleQemuPeer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeJSONError(w, http.StatusMethodNotAllowed, "expected PUT")
		return
	}
	if c.link == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "qemu stream link is not enabled")
		return
	}
	var req struct {
		PID int `json:"pid"`
	}
	limited := http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
	if err := DecodeStrictJSON(limited, &req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body exceeds maximum size of %d bytes", maxControlBodyBytes))
			return
		}
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	if err := c.link.AuthorizePeerPID(req.PID); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrQemuPeerAlreadyAuthorized) {
			status = http.StatusConflict
		}
		writeJSONError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "authorized",
		"pid":    req.PID,
	})
}

func (c *ControlServer) handleIngress(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ingress": c.ingress.List()})
	case http.MethodPost:
		var spec IngressSpec
		limited := http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
		if err := DecodeStrictJSON(limited, &spec); err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body exceeds maximum size of %d bytes", maxControlBodyBytes))
				return
			}
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
			return
		}
		created, err := c.ingress.Add(spec)
		if err != nil {
			status := http.StatusBadRequest
			switch {
			case errors.Is(err, ErrReservedIngressID):
				status = http.StatusForbidden
			case errors.Is(err, ErrStalePolicyGeneration), errors.Is(err, ErrIngressIDExists), errors.Is(err, ErrIngressOperationCanceled):
				status = http.StatusConflict
			}
			writeJSONError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, created)
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "expected GET or POST")
	}
}

func (c *ControlServer) handleIngressByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeJSONError(w, http.StatusMethodNotAllowed, "expected DELETE")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/ingress/")
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing ingress rule id")
		return
	}
	if err := ValidateIngressID(id, false); err != nil {
		status := http.StatusBadRequest
		if strings.HasPrefix(id, InternalIngressPrefix) {
			status = http.StatusForbidden
		}
		writeJSONError(w, status, err.Error())
		return
	}
	query := r.URL.Query()
	var expectedGen uint64
	if rawGen := query.Get("policy_generation"); rawGen != "" {
		parsed, err := strconv.ParseUint(rawGen, 10, 64)
		if err != nil || parsed == 0 {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid policy_generation %q", rawGen))
			return
		}
		expectedGen = parsed
	}
	opID := query.Get("operation_id")
	if err := ValidateOperationID(opID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	matchOpOnly := false
	if rawMatch := query.Get("match_operation"); rawMatch != "" {
		switch rawMatch {
		case "1", "true":
			matchOpOnly = true
		case "0", "false":
			matchOpOnly = false
		default:
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid match_operation %q", rawMatch))
			return
		}
		if matchOpOnly && opID == "" {
			writeJSONError(w, http.StatusBadRequest, "match_operation requires operation_id")
			return
		}
	}
	instanceID := query.Get("instance_id")
	if err := ValidateInstanceID(instanceID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := c.ingress.RemoveWithOptions(id, expectedGen, opID, matchOpOnly, instanceID); err != nil {
		status := http.StatusNotFound
		switch {
		case errors.Is(err, ErrReservedIngressID):
			status = http.StatusForbidden
		case errors.Is(err, ErrStalePolicyGeneration):
			status = http.StatusConflict
		}
		writeJSONError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

func (c *ControlServer) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "expected GET")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": c.policy.Events()})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
