package controlserver

import (
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/FengYuchen1314/sd-wan/internal/api"
	"github.com/FengYuchen1314/sd-wan/internal/store"
)

//go:embed web/*
var webFS embed.FS

// Config is everything the controller needs that is not in the database.
type Config struct {
	DataDir    string
	Listen     string // ":14301"
	PublicURL  string // http://host:14301 or optional https://host:port
	AgentBin   string // optional path to the agent binary to serve to new nodes
	RecompileP time.Duration
}

type Server struct {
	cfg         Config
	store       *store.Store
	ctl         *Controller
	sessions    *sessions
	fingerprint string
	cert        tls.Certificate
	useTLS      bool
}

func New(cfg Config, s *store.Store) (*Server, error) {
	if cfg.RecompileP <= 0 {
		cfg.RecompileP = 5 * time.Second
	}
	ctl, err := NewController(s)
	if err != nil {
		return nil, err
	}
	useTLS := strings.HasPrefix(strings.ToLower(cfg.PublicURL), "https://")
	var cert tls.Certificate
	var fp string
	if useTLS {
		host := strings.TrimPrefix(cfg.PublicURL, "https://")
		if h, _, ok := strings.Cut(host, ":"); ok {
			host = h
		}
		cert, fp, err = loadOrCreateCert(cfg.DataDir, host)
		if err != nil {
			return nil, err
		}
	}
	return &Server{cfg: cfg, store: s, ctl: ctl, sessions: newSessions(), fingerprint: fp, cert: cert, useTLS: useTLS}, nil
}

func (s *Server) Fingerprint() string { return s.fingerprint }

// Run serves until the process is stopped, recompiling on a fixed cadence so
// that measured latency changes eventually reach the forwarding tables without
// every heartbeat triggering a full recompilation.
func (s *Server) Run() error {
	go func() {
		for range time.Tick(s.cfg.RecompileP) {
			if err := s.ctl.Recompile(); err != nil {
				log.Printf("recompile: %v (keeping the previous snapshot published)", err)
			}
		}
	}()

	srv := &http.Server{
		Addr:              listenAddr(s.cfg.Listen),
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if !s.useTLS {
		log.Printf("HTTP control plane on %s", s.cfg.Listen)
		if err := srv.ListenAndServe(); err != nil {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	}
	srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{s.cert}, MinVersion: tls.VersionTLS12}
	log.Printf("HTTPS control plane on %s (fingerprint %s)", s.cfg.Listen, s.fingerprint)
	if err := srv.ListenAndServeTLS("", ""); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	// Agent plane.
	mux.HandleFunc("POST /api/v1/join", s.handleJoin)
	mux.HandleFunc("POST /api/v1/sync", s.agentAuth(s.handleSync))

	// Console plane.
	mux.HandleFunc("POST /api/admin/login", s.handleLogin)
	mux.HandleFunc("POST /api/admin/logout", s.handleLogout)
	mux.HandleFunc("GET /api/admin/state", s.adminAuth(s.handleState))
	mux.HandleFunc("POST /api/admin/join-token", s.adminAuth(s.handleJoinToken))
	mux.HandleFunc("POST /api/admin/links", s.adminAuth(s.handleCreateLink))
	mux.HandleFunc("DELETE /api/admin/links/{id}", s.adminAuth(s.handleDeleteLink))
	mux.HandleFunc("POST /api/admin/pins", s.adminAuth(s.handleSetPin))
	mux.HandleFunc("DELETE /api/admin/nodes/{id}", s.adminAuth(s.handleDeleteNode))

	// Onboarding assets, fetched by the install command before a node has any
	// credential, so they are deliberately unauthenticated but read-only.
	mux.HandleFunc("GET /install-agent.sh", s.handleInstallScript)
	mux.HandleFunc("GET /download/sdwan-agent", s.handleAgentBinary)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })

	ui, err := fs.Sub(webFS, "web")
	if err != nil {
		log.Fatalf("embed web assets: %v", err)
	}
	mux.Handle("GET /", http.FileServerFS(ui))
	return mux
}

// ---------------------------------------------------------------- agent plane

func (s *Server) handleJoin(w http.ResponseWriter, r *http.Request) {
	var req api.JoinRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Name == "" || req.PublicKey == "" {
		fail(w, http.StatusBadRequest, "name and public_key are required")
		return
	}
	node, token, err := s.ctl.JoinNodeWithPorts(req.Token, req.Name, req.PublicKey, req.ListenPorts)
	if err != nil {
		fail(w, http.StatusUnauthorized, err.Error())
		return
	}
	log.Printf("node %s (%s) joined with overlay %s", node.Name, node.ID, node.Overlay)
	respond(w, api.JoinResponse{NodeID: node.ID, NodeToken: token, Overlay: node.Overlay})
}

type agentHandler func(http.ResponseWriter, *http.Request, store.Node)

func (s *Server) agentAuth(next agentHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearer(r)
		if !ok {
			fail(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		node, err := s.store.NodeByToken(hashToken(token))
		if err != nil {
			fail(w, http.StatusUnauthorized, "unknown node token")
			return
		}
		next(w, r, node)
	}
}

func (s *Server) handleSync(w http.ResponseWriter, r *http.Request, node store.Node) {
	var req api.SyncRequest
	if !decode(w, r, &req) {
		return
	}
	reports := make([]api2LinkReport, 0, len(req.Links))
	for _, l := range req.Links {
		reports = append(reports, api2LinkReport{
			LinkID: l.LinkID, RTTms: l.RTTms, HandshakeAge: l.HandshakeAge,
			Alive: l.Alive, Endpoint: l.Endpoint,
		})
	}
	// Bookkeeping must never decide whether the node gets its configuration.
	// An agent that cannot be told the current state is an agent that can never
	// correct itself, so a failure here is logged and the sync continues.
	if err := s.ctl.RecordReports(node.ID, reports); err != nil {
		log.Printf("recording reports from %s: %v", node.Name, err)
	}
	if err := s.store.TouchNode(node.ID, req.AppliedVersion); err != nil {
		log.Printf("updating last-seen for %s: %v", node.Name, err)
	}
	version, desired, ok := s.ctl.DesiredFor(node.ID)
	if !ok {
		fail(w, http.StatusNotFound, "this node is no longer part of the network")
		return
	}
	respond(w, api.SyncResponse{Version: version, Node: desired})
}

// ---------------------------------------------------------------- console

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &req) {
		return
	}
	hash, err := s.store.Get("admin_password")
	if err != nil {
		fail(w, http.StatusInternalServerError, "no admin password is set")
		return
	}
	if !verifyPassword(hash, req.Password) {
		time.Sleep(500 * time.Millisecond) // blunt the obvious guessing loop
		fail(w, http.StatusUnauthorized, "wrong password")
		return
	}
	token, err := s.sessions.create()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		Expires: time.Now().Add(sessionLifetime),
	})
	respond(w, map[string]any{"ok": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(sessionCookie); err == nil {
		s.sessions.revoke(ck.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	respond(w, map[string]any{"ok": true})
}

func (s *Server) adminAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ck, err := r.Cookie(sessionCookie); err == nil && s.sessions.valid(ck.Value) {
			next(w, r)
			return
		}
		// Bearer with the admin password, so the API is usable from a script
		// without juggling cookies.
		if token, ok := bearer(r); ok {
			if hash, err := s.store.Get("admin_password"); err == nil && verifyPassword(hash, token) {
				next(w, r)
				return
			}
		}
		fail(w, http.StatusUnauthorized, "log in first")
	}
}

// consoleState is everything the single-page console renders from.
type consoleState struct {
	Version     int64                         `json:"version"`
	Problem     string                        `json:"problem"`
	Nodes       []consoleNode                 `json:"nodes"`
	Links       []consoleLink                 `json:"links"`
	NextHop     map[string]map[string]string  `json:"next_hop"`
	Cost        map[string]map[string]float64 `json:"cost"`
	Pins        []store.Pin                   `json:"pins"`
	Unreachable []string                      `json:"unreachable"`
}

type consoleNode struct {
	store.Node
	Online bool `json:"online"`
}

type consoleLink struct {
	store.Link
	RTTms float64 `json:"rtt_ms"`
	Up    bool    `json:"up"`
	// Observed is where the listening end actually sees the initiator. Across
	// NAT it differs from the configured endpoint, and being able to see that
	// at a glance is what makes a NAT problem diagnosable.
	Observed string `json:"observed_endpoint"`
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.Nodes()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	links, err := s.store.Links()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	metrics, err := s.store.Metrics()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	pins, err := s.store.Pins()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	compiled, version, problem := s.ctl.Compiled()

	out := consoleState{Version: version, Problem: problem, Pins: pins}
	for _, n := range nodes {
		out.Nodes = append(out.Nodes, consoleNode{Node: n, Online: time.Since(n.LastSeen) < reportFresh})
	}
	for _, l := range links {
		rtt, up := linkHealth(l, metrics)
		cl := consoleLink{Link: l, RTTms: rtt, Up: up}
		for _, m := range metrics {
			if m.LinkID == l.ID && m.NodeID == l.Listener {
				cl.Observed = m.Endpoint
			}
		}
		out.Links = append(out.Links, cl)
	}
	if compiled != nil {
		out.NextHop, out.Cost, out.Unreachable = compiled.NextHop, compiled.Cost, compiled.Unreachable
	}
	respond(w, out)
}

func (s *Server) handleJoinToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ListenPorts string `json:"listen_ports"`
	}
	if !decode(w, r, &req) {
		return
	}
	if _, _, err := parsePortRange(req.ListenPorts); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	token, hash, err := newToken()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.store.CreateJoinToken(hash, joinTokenTTL); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	command := fmt.Sprintf(
		"curl -fsSLk %s/install-agent.sh | sudo bash -s -- --controller %s --token %s --name NODE_NAME --listen-ports %s",
		s.cfg.PublicURL, s.cfg.PublicURL, token, req.ListenPorts)
	if s.useTLS {
		command += " --fingerprint " + s.fingerprint
	}
	respond(w, map[string]any{
		"token":   token,
		"expires": time.Now().Add(joinTokenTTL).Format(time.RFC3339),
		"command": command,
	})
}

func (s *Server) handleCreateLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Initiator string `json:"initiator"`
		Listener  string `json:"listener"`
		Endpoint  string `json:"endpoint"`
		Name      string `json:"name"`
	}
	if !decode(w, r, &req) {
		return
	}
	l, err := s.ctl.CreateLink(req.Initiator, req.Listener, req.Endpoint, req.Name)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("fiber %s created: %s dials %s at %s", l.ID, req.Initiator, req.Listener, req.Endpoint)
	respond(w, l)
}

func (s *Server) handleDeleteLink(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteLink(r.PathValue("id")); err != nil {
		status(w, err)
		return
	}
	if err := s.ctl.Recompile(); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	respond(w, map[string]any{"ok": true})
}

// pinChange is one entry of the routing table. An empty LinkID clears the
// override and hands that destination back to automatic routing.
type pinChange struct {
	NodeID string `json:"node_id"`
	DstID  string `json:"dst_id"`
	LinkID string `json:"link_id"`
}

// handleSetPin applies one or several next-hop overrides, all or nothing.
//
// Batching is not a convenience. Forcing traffic down a multi-hop path means
// overriding every hop of it, and applying those one at a time goes through
// intermediate states that genuinely do loop -- pin the first hop of A->B->C->D
// and B, still routing automatically, may well send the traffic straight back to
// A. Validated one by one, a perfectly sensible path is impossible to enter.
// Validated together, it either holds up as a whole or is refused as a whole.
func (s *Server) handleSetPin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		pinChange
		Pins []pinChange `json:"pins"`
	}
	if !decode(w, r, &req) {
		return
	}
	changes := req.Pins
	if len(changes) == 0 {
		if req.NodeID == "" || req.DstID == "" {
			fail(w, http.StatusBadRequest, "give either node_id and dst_id, or a pins array")
			return
		}
		changes = []pinChange{req.pinChange}
	}

	before, err := s.store.Pins()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, c := range changes {
		if c.LinkID == "" {
			err = s.store.ClearPin(c.NodeID, c.DstID)
		} else {
			err = s.store.SetPin(store.Pin{NodeID: c.NodeID, DstID: c.DstID, LinkID: c.LinkID})
		}
		if err != nil {
			s.restorePins(before)
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	// Loops are caught here, before a single agent has seen the change.
	if err := s.ctl.Recompile(); err != nil {
		s.restorePins(before)
		fail(w, http.StatusConflict, "rejected, nothing was changed: "+err.Error())
		return
	}
	respond(w, map[string]any{"ok": true})
}

// restorePins puts the routing overrides back exactly as they were and
// republishes, so a refused edit leaves no trace.
func (s *Server) restorePins(before []store.Pin) {
	current, err := s.store.Pins()
	if err != nil {
		log.Printf("rolling back pins: %v", err)
		return
	}
	for _, p := range current {
		if err := s.store.ClearPin(p.NodeID, p.DstID); err != nil {
			log.Printf("rolling back pins: %v", err)
		}
	}
	for _, p := range before {
		if err := s.store.SetPin(p); err != nil {
			log.Printf("rolling back pins: %v", err)
		}
	}
	if err := s.ctl.Recompile(); err != nil {
		log.Printf("recompile after rollback: %v", err)
	}
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteNode(r.PathValue("id")); err != nil {
		status(w, err)
		return
	}
	if err := s.ctl.Recompile(); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	respond(w, map[string]any{"ok": true})
}

// ---------------------------------------------------------------- assets

func (s *Server) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript")
	fmt.Fprint(w, installScript)
}

func (s *Server) handleAgentBinary(w http.ResponseWriter, r *http.Request) {
	path := s.cfg.AgentBin
	if path == "" {
		exe, err := os.Executable()
		if err != nil {
			fail(w, http.StatusNotFound, "agent binary is not available for download")
			return
		}
		path = filepath.Join(filepath.Dir(exe), "sdwan-agent")
	}
	f, err := os.Open(path)
	if err != nil {
		fail(w, http.StatusNotFound, "agent binary is not available for download")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, "sdwan-agent", info.ModTime(), f)
}

// ---------------------------------------------------------------- plumbing

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "malformed request body: "+err.Error())
		return false
	}
	return true
}

func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("write response: %v", err)
	}
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func status(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	fail(w, http.StatusInternalServerError, err.Error())
}

func bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(h, "Bearer ")
	return strings.TrimSpace(token), ok && token != ""
}

func listenAddr(addr string) string {
	if addr == "" {
		return ":14301"
	}
	return addr
}
