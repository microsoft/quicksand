package netstack

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// ControlServer exposes a local HTTP JSON API for runtime policy updates,
// dynamic ingress management, and audit event retrieval.
type ControlServer struct {
	listener net.Listener
	server   *http.Server
	token    string
	policy   *PolicyEngine
	ingress  *IngressManager
}

// StartControlServer binds a loopback TCP listener and starts serving control requests.
func StartControlServer(
	listenSpec string,
	token string,
	policy *PolicyEngine,
	ingress *IngressManager,
) (*ControlServer, error) {
	addr := strings.TrimPrefix(listenSpec, "tcp:")
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen control %s: %w", addr, err)
	}

	cs := &ControlServer{
		listener: ln,
		token:    token,
		policy:   policy,
		ingress:  ingress,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", cs.withAuth(cs.handleHealth))
	mux.HandleFunc("/policy", cs.withAuth(cs.handlePolicy))
	mux.HandleFunc("/ingress", cs.withAuth(cs.handleIngress))
	mux.HandleFunc("/ingress/", cs.withAuth(cs.handleIngressByID))
	mux.HandleFunc("/events", cs.withAuth(cs.handleEvents))

	cs.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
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
	return c.server.Shutdown(ctx)
}

func (c *ControlServer) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c.token != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(c.token)) != 1 {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
		}
		next(w, r)
	}
}

func (c *ControlServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (c *ControlServer) handlePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeJSONError(w, http.StatusMethodNotAllowed, "expected PUT")
		return
	}
	var cfg PolicyConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	if err := c.policy.Update(cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (c *ControlServer) handleIngress(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ingress": c.ingress.List()})
	case http.MethodPost:
		var spec IngressSpec
		if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
			return
		}
		created, err := c.ingress.Add(spec)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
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
	if err := c.ingress.Remove(id); err != nil {
		writeJSONError(w, http.StatusNotFound, err.Error())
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
