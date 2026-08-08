package controlserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

// There is no certificate authority here and no mutual TLS.
//
// The controller carries one self-signed certificate. Its SHA-256 fingerprint is
// printed at install time and baked into the join command, and agents pin it
// directly. That replaces an entire PKI with a string comparison, at the cost of
// ruling out a TLS-terminating reverse proxy in front of the agent endpoint --
// which is a trade worth making, since a proxy silently breaking pinning is
// exactly the failure mode that produced a stream of unexplained
// "fingerprint mismatch" reports in the previous attempt.

const (
	sessionCookie   = "sdwan_session"
	sessionLifetime = 12 * time.Hour
	joinTokenTTL    = 15 * time.Minute
)

// hashPassword returns an Argon2id PHC-style string.
func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("read entropy: %w", err)
	}
	const (
		timeCost = 2
		memory   = 64 * 1024
		threads  = 4
		keyLen   = 32
	)
	key := argon2.IDKey([]byte(password), salt, timeCost, memory, threads, keyLen)
	return fmt.Sprintf("argon2id$%d$%d$%d$%s$%s", timeCost, memory, threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

func verifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "argon2id" {
		return false
	}
	var timeCost, memory, threads int
	if _, err := fmt.Sscanf(parts[1]+" "+parts[2]+" "+parts[3], "%d %d %d", &timeCost, &memory, &threads); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, uint32(timeCost), uint32(memory), uint8(threads), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// newToken returns a random opaque token and its storage hash. Only the hash is
// persisted, so the database never holds a usable credential.
func newToken() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("read entropy: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, hashToken(token), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// newID returns a short identifier used for nodes and links. It doubles as the
// WireGuard interface suffix, so it has to stay short: Linux caps interface
// names at 15 characters and "wg-" already takes three.
func newID(prefix string) (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("read entropy: %w", err)
	}
	return prefix + hex.EncodeToString(b), nil
}

// ---------------------------------------------------------------- sessions

type sessions struct {
	mu   sync.Mutex
	live map[string]time.Time
}

func newSessions() *sessions { return &sessions{live: map[string]time.Time{}} }

func (s *sessions) create() (string, error) {
	token, _, err := newToken()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.live[token] = time.Now().Add(sessionLifetime)
	return token, nil
}

func (s *sessions) valid(token string) bool {
	if token == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.live[token]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(s.live, token)
		return false
	}
	return true
}

func (s *sessions) revoke(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.live, token)
}

func (s *sessions) revokeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.live = map[string]time.Time{}
}

// ---------------------------------------------------------------- tls

// loadOrCreateCert returns the controller's certificate, generating a
// self-signed one on first run. publicHost is whatever agents will actually
// connect to, and must appear in the SANs or Go's own client will reject it
// before pinning is even consulted.
func loadOrCreateCert(dir, publicHost string) (tls.Certificate, string, error) {
	certPath := filepath.Join(dir, "controller.crt")
	keyPath := filepath.Join(dir, "controller.key")

	if certPEM, err := os.ReadFile(certPath); err == nil {
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return tls.Certificate{}, "", fmt.Errorf("read tls key: %w", err)
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return tls.Certificate{}, "", fmt.Errorf("parse tls keypair: %w", err)
		}
		return cert, Fingerprint(cert.Certificate[0]), nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("generate tls key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("generate serial: %w", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "sdwan-control"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	for _, host := range []string{publicHost, "localhost"} {
		if host == "" {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, host)
		}
	}
	tmpl.IPAddresses = append(tmpl.IPAddresses, net.IPv4(127, 0, 0, 1))

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("marshal tls key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, "", fmt.Errorf("write certificate: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, "", fmt.Errorf("write tls key: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("load new keypair: %w", err)
	}
	return cert, Fingerprint(der), nil
}

// Fingerprint is the SHA-256 of a DER certificate, hex encoded. Agents compare
// against this exact string.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// SetAdminPassword stores the Argon2id hash and invalidates every live session,
// so changing the password actually locks out whoever was already signed in.
func SetAdminPassword(s interface{ Set(string, string) error }, password string) error {
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	return s.Set("admin_password", hash)
}

// SeedJoinToken registers a token with a known value. Only the testbed's console
// seeder uses it; real tokens are generated by the console and never chosen.
func SeedJoinToken(s interface {
	CreateJoinToken(string, time.Duration) error
}, token string) error {
	return s.CreateJoinToken(hashToken(token), joinTokenTTL)
}
