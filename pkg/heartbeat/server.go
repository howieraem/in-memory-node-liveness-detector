/*
Copyright The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package heartbeat

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"k8s.io/klog/v2"
)

const (
	// HeartbeatPath is the HTTP path receiving node heartbeat POST requests.
	HeartbeatPath = "/v1/heartbeat"
	// DefaultListenAddr is the default listen address for the heartbeat HTTP server.
	DefaultListenAddr = ":8080"

	maxHeartbeatBodyBytes = 4096
)

// Request is the JSON body sent by the DaemonSet node agent to HeartbeatPath.
type Request struct {
	NodeName string `json:"nodeName"`
}

// Server serves authenticated node heartbeat ingestion and /healthz /readyz
// probes for the in-memory detector Deployment.
type Server struct {
	store *Store
	auth  Authenticator
	mux   *http.ServeMux
}

// NewServer creates a heartbeat HTTP handler backed by store and auth.
func NewServer(store *Store, auth Authenticator) (*Server, error) {
	if store == nil {
		return nil, fmt.Errorf("heartbeat store must not be nil")
	}
	if auth == nil {
		return nil, fmt.Errorf("heartbeat authenticator must not be nil")
	}

	s := &Server{
		store: store,
		auth:  auth,
		mux:   http.NewServeMux(),
	}
	s.mux.HandleFunc(HeartbeatPath, s.handleHeartbeat)
	s.mux.HandleFunc("/healthz", handleOK)
	s.mux.HandleFunc("/readyz", handleOK)
	return s, nil
}

// Handler returns the HTTP handler for the heartbeat server.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxHeartbeatBodyBytes)
	var req Request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	nodeName := strings.TrimSpace(req.NodeName)
	if nodeName == "" {
		http.Error(w, "nodeName must not be empty", http.StatusBadRequest)
		return
	}

	if err := s.auth.Authenticate(r.Context(), r, nodeName); err != nil {
		logger := klog.FromContext(r.Context())
		switch {
		case errors.Is(err, ErrForbidden):
			logger.V(2).Info("Rejected heartbeat authentication",
				"node", nodeName,
				"remoteAddr", r.RemoteAddr,
				"err", err,
			)
			http.Error(w, "forbidden", http.StatusForbidden)
		case errors.Is(err, ErrUnavailable):
			logger.Error(err, "Heartbeat authentication unavailable",
				"node", nodeName,
				"remoteAddr", r.RemoteAddr,
			)
			http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
		default:
			logger.V(2).Info("Rejected heartbeat authentication",
				"node", nodeName,
				"remoteAddr", r.RemoteAddr,
				"err", err,
			)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}
		return
	}

	s.store.Record(nodeName)
	w.WriteHeader(http.StatusNoContent)
}

func handleOK(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}
