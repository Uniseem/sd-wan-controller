// Package agent is what runs on every node. It holds one WireGuard device per
// fiber in-process, keeps the kernel's forwarding table equal to whatever the
// controller last published, and reports each fiber's latency back.
//
// It is a converger, not a command processor: every sync returns the node's
// entire desired state and the agent makes reality match it. A missed message
// therefore cannot leave a node half-configured, which is the property that lets
// the controller be restarted, rolled back or briefly unreachable without anyone
// having to reason about ordering.
package agent

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"github.com/FengYuchen1314/sd-wan/internal/api"
	"github.com/FengYuchen1314/sd-wan/internal/netcfg"
	"github.com/FengYuchen1314/sd-wan/internal/state"
	"github.com/FengYuchen1314/sd-wan/internal/wgdev"
)

const (
	syncInterval = 5 * time.Second
	probeTimeout = 2 * time.Second
	// A fiber whose handshake is older than this is not carrying traffic.
	handshakeStale = 180 * time.Second
	// How many probes in a row may fail before the fiber is declared down. Three
	// gives ~15s of detection while riding out a single lost packet, which would
	// otherwise flap routes across the whole network.
	maxProbeFailures = 3
	// If the controller stays unreachable this long after a configuration that
	// failed to apply, fall back to the last state known to have worked.
	revertAfter = 60 * time.Second
)

// Identity is the node's durable credentials. The private key is generated here
// and never sent anywhere.
type Identity struct {
	NodeID      string `json:"node_id"`
	NodeToken   string `json:"node_token"`
	PrivateKey  string `json:"private_key"`
	PublicKey   string `json:"public_key"`
	Overlay     string `json:"overlay"`
	Controller  string `json:"controller"`
	Fingerprint string `json:"fingerprint"`
}

type Agent struct {
	dir      string
	id       Identity
	client   *http.Client
	devices  map[string]*wgdev.Device
	applied  map[string]state.Link // what each live device was configured from
	rtt      map[string]*ewma
	misses   map[string]int // consecutive failed probes, per fiber
	version  int64
	lastGood *state.Node
	badSince time.Time
}

func New(dir string) (*Agent, error) {
	id, err := loadIdentity(dir)
	if err != nil {
		return nil, err
	}
	return &Agent{
		dir:     dir,
		id:      id,
		client:  controllerClient(id.Controller, id.Fingerprint),
		devices: map[string]*wgdev.Device{},
		applied: map[string]state.Link{},
		rtt:     map[string]*ewma{},
		misses:  map[string]int{},
	}, nil
}

// Join enrolls a brand-new node: generate a keypair locally, hand the public
// half to the controller with the one-time token, and store what comes back.
func Join(dir, controller, fingerprint, token, name, listenPorts string) (Identity, error) {
	priv, pub, err := wgdev.GenerateKeypair()
	if err != nil {
		return Identity{}, err
	}
	id := Identity{
		PrivateKey:  priv.Hex(),
		PublicKey:   pub.Hex(),
		Controller:  controller,
		Fingerprint: fingerprint,
	}
	body, err := json.Marshal(api.JoinRequest{Token: token, Name: name, PublicKey: pub.Hex(), ListenPorts: listenPorts})
	if err != nil {
		return Identity{}, fmt.Errorf("encode join request: %w", err)
	}
	resp, err := controllerClient(controller, fingerprint).Post(controller+"/api/v1/join", "application/json", bytes.NewReader(body))
	if err != nil {
		return Identity{}, fmt.Errorf("reach controller at %s: %w", controller, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Identity{}, fmt.Errorf("controller rejected the join: %s", errorFrom(resp))
	}
	var out api.JoinResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return Identity{}, fmt.Errorf("decode join response: %w", err)
	}
	id.NodeID, id.NodeToken, id.Overlay = out.NodeID, out.NodeToken, out.Overlay
	if err := saveIdentity(dir, id); err != nil {
		return Identity{}, err
	}
	return id, nil
}

// Run is the whole agent loop.
func (a *Agent) Run() error {
	if err := netcfg.EnableForwarding(); err != nil {
		return err
	}
	// Come up on the last configuration known to work before talking to anyone.
	// A node that reboots while the controller is down still rejoins the overlay.
	if good, err := a.loadLastGood(); err == nil && good != nil {
		if err := a.apply(*good); err != nil {
			log.Printf("applying last known good configuration: %v", err)
		} else {
			a.lastGood = good
			log.Printf("restored last known good configuration (%d fibers)", len(good.Links))
		}
	}

	for {
		a.tick()
		time.Sleep(syncInterval)
	}
}

func (a *Agent) tick() {
	reports := a.probeAll()

	resp, err := a.sync(reports)
	if err != nil {
		log.Printf("sync: %v", err)
		a.considerRevert()
		return
	}
	a.badSince = time.Time{}
	if resp.Version == a.version {
		return
	}
	if err := a.apply(resp.Node); err != nil {
		log.Printf("applying config v%d: %v", resp.Version, err)
		a.considerRevert()
		return
	}
	a.version = resp.Version
	node := resp.Node
	a.lastGood = &node
	if err := a.saveLastGood(node); err != nil {
		log.Printf("saving last known good: %v", err)
	}
	log.Printf("applied config v%d: %d fibers, %d routes", resp.Version, len(node.Links), len(node.Routes))
}

// considerRevert restores the last working configuration once the controller has
// been unreachable, or has been handing us something unusable, for long enough.
// Without this an operator can push one bad change and lose the network they
// would have used to push the fix.
func (a *Agent) considerRevert() {
	if a.lastGood == nil {
		return
	}
	if a.badSince.IsZero() {
		a.badSince = time.Now()
		return
	}
	if time.Since(a.badSince) < revertAfter {
		return
	}
	log.Printf("reverting to the last known good configuration")
	if err := a.apply(*a.lastGood); err != nil {
		log.Printf("revert failed: %v", err)
	}
	a.badSince = time.Now()
}

// apply makes the machine match a desired state.
func (a *Agent) apply(n state.Node) error {
	overlay := n.Overlay
	if overlay == "" {
		overlay = a.id.Overlay
	}
	overlayIP, err := netcfg.SetupOverlay(overlay)
	if err != nil {
		return err
	}

	want := make(map[string]state.Link, len(n.Links))
	for _, l := range n.Links {
		want[l.ID] = l
	}
	// Retire fibers that are gone or whose parameters changed. Closing the
	// device removes its interface, so a changed fiber is rebuilt rather than
	// patched -- there is no partially-reconfigured state to reason about.
	for id, dev := range a.devices {
		if l, ok := want[id]; ok && reflect.DeepEqual(l, a.applied[id]) {
			continue
		}
		dev.Close()
		delete(a.devices, id)
		delete(a.applied, id)
	}
	for id, l := range want {
		if _, ok := a.devices[id]; ok {
			continue
		}
		dev, err := wgdev.Open(l, a.id.PrivateKey, device.LogLevelError)
		if err != nil {
			return err
		}
		if err := netcfg.SetupLink(l); err != nil {
			dev.Close()
			return err
		}
		a.devices[id] = dev
		a.applied[id] = l
	}

	// Routes last: a route can only be installed once its fiber exists.
	return netcfg.SyncRoutes(n.Routes, overlayIP)
}

func (a *Agent) probeAll() []api.LinkReport {
	out := make([]api.LinkReport, 0, len(a.devices))
	for id, dev := range a.devices {
		l := a.applied[id]
		report := api.LinkReport{LinkID: id, HandshakeAge: -1}

		if sec, err := dev.LastHandshake(); err != nil {
			log.Printf("reading handshake state for %s: %v", id, err)
		} else if sec > 0 {
			report.HandshakeAge = time.Now().Unix() - sec
		}

		if ep, err := dev.PeerEndpoint(); err == nil {
			report.Endpoint = ep
		}

		fresh := report.HandshakeAge >= 0 &&
			time.Duration(report.HandshakeAge)*time.Second < handshakeStale
		if !fresh {
			// Never measure a fiber that has not handshaked: the first exchange
			// pays for the handshake and would be reported as a link an order of
			// magnitude slower than it really is.
			a.misses[id] = 0
			out = append(out, report)
			continue
		}

		e, ok := a.rtt[id]
		if !ok {
			e = &ewma{}
			a.rtt[id] = e
		}
		if d, err := probeRTT(l.PeerTransport, probeTimeout); err == nil {
			a.misses[id] = 0
			report.RTTms = e.observe(float64(d.Microseconds()) / 1000)
			report.Alive = true
		} else {
			a.misses[id]++
			report.RTTms = e.value
			report.Alive = a.misses[id] < maxProbeFailures
		}
		out = append(out, report)
	}
	return out
}

func (a *Agent) sync(reports []api.LinkReport) (api.SyncResponse, error) {
	var out api.SyncResponse
	body, err := json.Marshal(api.SyncRequest{AppliedVersion: a.version, Links: reports})
	if err != nil {
		return out, fmt.Errorf("encode sync request: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, a.id.Controller+"/api/v1/sync", bytes.NewReader(body))
	if err != nil {
		return out, fmt.Errorf("build sync request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+a.id.NodeToken)

	resp, err := a.client.Do(req)
	if err != nil {
		return out, fmt.Errorf("reach controller: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("controller returned %s: %s", resp.Status, errorFrom(resp))
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return out, fmt.Errorf("decode sync response: %w", err)
	}
	return out, nil
}

// ---------------------------------------------------------------- storage

func identityPath(dir string) string { return filepath.Join(dir, "identity.json") }
func lastGoodPath(dir string) string { return filepath.Join(dir, "last-known-good.json") }

func loadIdentity(dir string) (Identity, error) {
	var id Identity
	raw, err := os.ReadFile(identityPath(dir))
	if err != nil {
		return id, fmt.Errorf("read identity (has this node joined yet?): %w", err)
	}
	if err := json.Unmarshal(raw, &id); err != nil {
		return id, fmt.Errorf("parse identity: %w", err)
	}
	return id, nil
}

func saveIdentity(dir string, id Identity) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	raw, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return fmt.Errorf("encode identity: %w", err)
	}
	return writeFileAtomic(identityPath(dir), raw, 0o600)
}

func (a *Agent) saveLastGood(n state.Node) error {
	raw, err := json.MarshalIndent(n, "", "  ")
	if err != nil {
		return fmt.Errorf("encode configuration: %w", err)
	}
	return writeFileAtomic(lastGoodPath(a.dir), raw, 0o600)
}

func (a *Agent) loadLastGood() (*state.Node, error) {
	raw, err := os.ReadFile(lastGoodPath(a.dir))
	if err != nil {
		return nil, err
	}
	var n state.Node
	if err := json.Unmarshal(raw, &n); err != nil {
		return nil, fmt.Errorf("parse saved configuration: %w", err)
	}
	return &n, nil
}

// writeFileAtomic avoids leaving a truncated identity or configuration behind if
// the machine loses power mid-write -- a node that cannot read its own identity
// has no way back into the network.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("install %s: %w", path, err)
	}
	return nil
}

// ---------------------------------------------------------------- transport

// controllerClient selects the deliberately simple HTTP control plane, or the
// optional HTTPS mode. HTTP is the default product mode: it makes a controller
// an ordinary IP:port service with no certificate or reverse-proxy machinery.
// HTTPS remains available when an operator wants certificate pinning.
func controllerClient(controller, fingerprint string) *http.Client {
	if strings.HasPrefix(strings.ToLower(controller), "http://") {
		return &http.Client{Timeout: 20 * time.Second}
	}
	return pinnedClient(fingerprint)
}

// pinnedClient trusts exactly one certificate, identified by its SHA-256
// fingerprint. Chain verification is switched off because there is no chain --
// this is the whole of the agent's trust decision, and it is why a TLS
// terminating proxy in front of the controller cannot be supported.
func pinnedClient(fingerprint string) *http.Client {
	return &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			DialContext:     (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			IdleConnTimeout: 90 * time.Second,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // replaced by the pin below, not omitted
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					if len(rawCerts) == 0 {
						return fmt.Errorf("controller presented no certificate")
					}
					sum := sha256.Sum256(rawCerts[0])
					got := hex.EncodeToString(sum[:])
					if got != fingerprint {
						return fmt.Errorf("controller certificate fingerprint is %s, expected %s", got, fingerprint)
					}
					return nil
				},
			},
		},
	}
}

func errorFrom(resp *http.Response) string {
	var body struct {
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err == nil && body.Error != "" {
		return body.Error
	}
	return resp.Status
}
