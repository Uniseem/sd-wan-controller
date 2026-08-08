package controlserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FengYuchen1314/sd-wan/internal/store"
)

const testPassword = "console-password"

func newTestServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	s, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	if err := SetAdminPassword(s, testPassword); err != nil {
		t.Fatalf("set password: %v", err)
	}
	srv, err := New(Config{DataDir: dir, Listen: ":0", PublicURL: "https://127.0.0.1:8443"}, s)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	return srv, s
}

// do issues an authenticated console request and returns the status and body,
// the way the browser and the end-to-end test both reach the API.
func do(t *testing.T, srv *Server, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testPassword)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)

	out := map[string]any{}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			out = map[string]any{"raw": rec.Body.String()}
		}
	}
	return rec.Code, out
}

func joinNode(t *testing.T, srv *Server, s *store.Store, name string) string {
	t.Helper()
	if err := s.CreateJoinToken(hashToken("tok-"+name), joinTokenTTL); err != nil {
		t.Fatalf("mint token: %v", err)
	}
	n, _, err := srv.ctl.JoinNode("tok-"+name, name, "bb"+name)
	if err != nil {
		t.Fatalf("join %s: %v", name, err)
	}
	return n.ID
}

func TestPinEndpointStoresThePin(t *testing.T) {
	srv, s := newTestServer(t)
	a := joinNode(t, srv, s, "A")
	b := joinNode(t, srv, s, "B")

	code, body := do(t, srv, http.MethodPost, "/api/admin/links",
		map[string]string{"initiator": a, "listener": b, "endpoint": "198.51.100.1:51820"})
	if code != http.StatusOK {
		t.Fatalf("create link: %d %v", code, body)
	}
	linkID, _ := body["id"].(string)
	if linkID == "" {
		t.Fatalf("create link returned no id: %v", body)
	}
	for _, node := range []string{a, b} {
		if err := s.RecordMetric(store.Metric{LinkID: linkID, NodeID: node, RTTms: 3, HandshakeAge: 2, Alive: true}); err != nil {
			t.Fatalf("record metric: %v", err)
		}
	}
	if err := srv.ctl.Recompile(); err != nil {
		t.Fatalf("recompile: %v", err)
	}

	code, body = do(t, srv, http.MethodPost, "/api/admin/pins",
		map[string]string{"node_id": a, "dst_id": b, "link_id": linkID})
	if code != http.StatusOK {
		t.Fatalf("set pin: %d %v", code, body)
	}

	pins, err := s.Pins()
	if err != nil {
		t.Fatalf("read pins: %v", err)
	}
	if len(pins) != 1 {
		t.Fatalf("stored %d pins, want 1 -- the endpoint reported success but nothing was saved", len(pins))
	}
	if pins[0].NodeID != a || pins[0].DstID != b || pins[0].LinkID != linkID {
		t.Errorf("stored pin = %+v, want {%s %s %s}", pins[0], a, b, linkID)
	}

	// And the console must report it back, since that is what renders the
	// override as selected in the routing table.
	code, body = do(t, srv, http.MethodGet, "/api/admin/state", nil)
	if code != http.StatusOK {
		t.Fatalf("state: %d %v", code, body)
	}
	reported, _ := body["pins"].([]any)
	if len(reported) != 1 {
		t.Errorf("console state reports %d pins, want 1", len(reported))
	}
}

func TestDeleteLinkEndpointRemovesIt(t *testing.T) {
	srv, s := newTestServer(t)
	a := joinNode(t, srv, s, "A")
	b := joinNode(t, srv, s, "B")

	_, body := do(t, srv, http.MethodPost, "/api/admin/links",
		map[string]string{"initiator": a, "listener": b, "endpoint": "198.51.100.1:51820"})
	linkID, _ := body["id"].(string)

	code, body := do(t, srv, http.MethodDelete, "/api/admin/links/"+linkID, nil)
	if code != http.StatusOK {
		t.Fatalf("delete link: %d %v", code, body)
	}
	links, err := s.Links()
	if err != nil {
		t.Fatalf("read links: %v", err)
	}
	if len(links) != 0 {
		t.Errorf("%d links remain after delete", len(links))
	}
}

func TestConsoleNeedsAuthentication(t *testing.T) {
	srv, _ := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/admin/state", nil)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated console request returned %d, want 401", rec.Code)
	}
}

func TestHTTPModeNeedsNoCertificateOrFingerprint(t *testing.T) {
	dir := t.TempDir()
	s, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := SetAdminPassword(s, testPassword); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{DataDir: dir, Listen: ":0", PublicURL: "http://198.51.100.7:14301"}, s)
	if err != nil {
		t.Fatal(err)
	}
	if srv.useTLS || srv.Fingerprint() != "" {
		t.Fatalf("HTTP server unexpectedly enabled TLS: tls=%v fingerprint=%q", srv.useTLS, srv.Fingerprint())
	}
	if _, err := os.Stat(filepath.Join(dir, "controller.crt")); !os.IsNotExist(err) {
		t.Fatalf("HTTP mode should not create a certificate, stat err=%v", err)
	}
	code, body := do(t, srv, http.MethodPost, "/api/admin/join-token", map[string]string{"listen_ports": "51820-51899"})
	if code != http.StatusOK {
		t.Fatalf("join token: %d %v", code, body)
	}
	command, _ := body["command"].(string)
	if strings.Contains(command, "--fingerprint") || !strings.Contains(command, "http://198.51.100.7:14301") || !strings.Contains(command, "--listen-ports 51820-51899") {
		t.Errorf("HTTP join command = %q", command)
	}
}
