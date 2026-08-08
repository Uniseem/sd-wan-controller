// Package wgdev owns the L1 data plane: one embedded wireguard-go device per
// fiber, driven in-process. There is no UAPI socket, no `wg` binary and no
// separate netd daemon -- the agent creates the TUN and speaks IpcSet directly.
package wgdev

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/FengYuchen1314/sd-wan/internal/state"
)

// Key is a curve25519 key, carried as hex because that is what the WireGuard
// IPC protocol speaks.
type Key [32]byte

func (k Key) Hex() string { return hex.EncodeToString(k[:]) }

// ParseKey decodes a hex-encoded key.
func ParseKey(s string) (Key, error) {
	var k Key
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return k, fmt.Errorf("decode key: %w", err)
	}
	if len(b) != 32 {
		return k, fmt.Errorf("key is %d bytes, want 32", len(b))
	}
	copy(k[:], b)
	return k, nil
}

// GenerateKeypair returns a fresh curve25519 private/public pair.
func GenerateKeypair() (priv, pub Key, err error) {
	if _, err = rand.Read(priv[:]); err != nil {
		return priv, pub, fmt.Errorf("read entropy: %w", err)
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return priv, pub, fmt.Errorf("derive public key: %w", err)
	}
	copy(pub[:], p)
	return priv, pub, nil
}

// Device is one live fiber.
type Device struct {
	ID  string
	dev *device.Device
	tun tun.Device
}

// Open creates the TUN, starts a wireguard-go device on it and applies the
// link's peer configuration.
func Open(l state.Link, privateKey string, logLevel int) (*Device, error) {
	name := state.IfName(l.ID)
	t, err := tun.CreateTUN(name, state.MTU)
	if err != nil {
		return nil, fmt.Errorf("create tun %s: %w", name, err)
	}
	d := device.NewDevice(t, conn.NewDefaultBind(), device.NewLogger(logLevel, name+": "))
	cfg, err := ipcConfig(l, privateKey)
	if err != nil {
		d.Close()
		return nil, err
	}
	if err := d.IpcSet(cfg); err != nil {
		d.Close()
		return nil, fmt.Errorf("configure %s: %w", name, err)
	}
	if err := d.Up(); err != nil {
		d.Close()
		return nil, fmt.Errorf("bring up %s: %w", name, err)
	}
	return &Device{ID: l.ID, dev: d, tun: t}, nil
}

// ipcConfig renders a link into the WireGuard IPC set-config format.
//
// allowed_ip is always 0.0.0.0/0. That is the whole point of the two-layer
// design: AllowedIPs stops being a forwarding table and becomes "accept
// whatever arrives on this fiber", handing every routing decision to the
// kernel FIB at L2.
func ipcConfig(l state.Link, privateKey string) (string, error) {
	priv, err := ParseKey(privateKey)
	if err != nil {
		return "", fmt.Errorf("link %s private key: %w", l.ID, err)
	}
	peer, err := ParseKey(l.PeerPublicKey)
	if err != nil {
		return "", fmt.Errorf("link %s peer key: %w", l.ID, err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", priv.Hex())
	fmt.Fprintf(&b, "listen_port=%d\n", l.ListenPort)
	fmt.Fprintf(&b, "replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", peer.Hex())
	fmt.Fprintf(&b, "allowed_ip=0.0.0.0/0\n")
	// Only the initiator dials and only the initiator keeps the NAT mapping
	// warm. Setting an endpoint on the listener is what breaks roaming.
	if l.Endpoint != "" {
		fmt.Fprintf(&b, "endpoint=%s\n", l.Endpoint)
	}
	if l.Keepalive > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", l.Keepalive)
	}
	return b.String(), nil
}

// Status returns the raw IPC state, used for handshake age and byte counters.
func (d *Device) Status() (string, error) {
	s, err := d.dev.IpcGet()
	if err != nil {
		return "", fmt.Errorf("read %s status: %w", state.IfName(d.ID), err)
	}
	return s, nil
}

// LastHandshake reports the peer's last handshake as a unix timestamp, or 0 if
// the fiber has never come up.
func (d *Device) LastHandshake() (int64, error) {
	s, err := d.Status()
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok {
			var sec int64
			if _, err := fmt.Sscanf(v, "%d", &sec); err != nil {
				return 0, fmt.Errorf("parse handshake time %q: %w", v, err)
			}
			return sec, nil
		}
	}
	return 0, nil
}

// PeerEndpoint reports the address this fiber's peer is actually being seen at.
//
// For the listening end of a link that crosses NAT this is the translated
// address the peer's gateway rewrote it to, learned from the authenticated
// handshake. It is the single most useful fact when a fiber will not come up,
// so it is reported to the controller and shown in the console.
func (d *Device) PeerEndpoint() (string, error) {
	s, err := d.Status()
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(line, "endpoint="); ok {
			return v, nil
		}
	}
	return "", nil
}

func (d *Device) Close() { d.dev.Close() }
