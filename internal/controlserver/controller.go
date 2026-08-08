package controlserver

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FengYuchen1314/sd-wan/internal/compiler"
	"github.com/FengYuchen1314/sd-wan/internal/state"
	"github.com/FengYuchen1314/sd-wan/internal/store"
)

// Address and port pools. Overlay addresses are the node identities users see;
// transport /31s exist only so each fiber can be probed and measured on its own.
const (
	overlayBase   = "10.88.0.0"
	transportBase = "100.64.0.0"
)

// reportFresh is how long an agent's report is trusted. Liveness itself is the
// agent's call -- it is the only party that can actually try the fiber -- but a
// report nobody has refreshed says nothing about the present.
const reportFresh = 60 * time.Second

// Controller holds the compiled view of the network. Everything that changes
// topology goes through it so that exactly one component decides what each node
// should be doing.
type Controller struct {
	store *store.Store

	mu       sync.Mutex
	version  int64
	digest   string
	nextHop  map[string]map[string]string // damping baseline for the next compile
	compiled *compiler.Result
	desired  map[string]state.Node
	problem  string // last compile failure, surfaced in the console
}

func NewController(s *store.Store) (*Controller, error) {
	c := &Controller{store: s, desired: map[string]state.Node{}}
	if v := s.GetOr("version", "0"); v != "0" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("read published version: %w", err)
		}
		c.version = n
	}
	if err := c.Recompile(); err != nil {
		// A controller that cannot compile still has to start, or a bad pin
		// would lock the operator out of the console that fixes it.
		c.problem = err.Error()
	}
	return c, nil
}

// Recompile rebuilds every node's desired state and publishes a new version if
// anything actually changed.
//
// On failure the previous snapshot stays published. Agents keep running the last
// good configuration rather than being handed something the controller itself
// could not validate.
func (c *Controller) Recompile() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.recompileLocked()
}

func (c *Controller) recompileLocked() error {
	nodes, err := c.store.Nodes()
	if err != nil {
		return err
	}
	links, err := c.store.Links()
	if err != nil {
		return err
	}
	metrics, err := c.store.Metrics()
	if err != nil {
		return err
	}
	pins, err := c.store.Pins()
	if err != nil {
		return err
	}

	cNodes := make([]compiler.Node, 0, len(nodes))
	for _, n := range nodes {
		cNodes = append(cNodes, compiler.Node{ID: n.ID, Name: n.Name, Overlay: n.Overlay})
	}
	cLinks := make([]compiler.Link, 0, len(links))
	for _, l := range links {
		rtt, up := linkHealth(l, metrics)
		cLinks = append(cLinks, compiler.Link{ID: l.ID, A: l.Initiator, B: l.Listener, RTTms: rtt, Up: up})
	}
	cPins := make([]compiler.Pin, 0, len(pins))
	for _, p := range pins {
		cPins = append(cPins, compiler.Pin{Node: p.NodeID, Dst: p.DstID, Link: p.LinkID})
	}

	res, err := compiler.Compile(cNodes, cLinks, cPins, c.nextHop, compiler.DefaultHysteresis)
	if err != nil {
		c.problem = err.Error()
		return err
	}
	c.problem = ""

	desired := make(map[string]state.Node, len(nodes))
	for _, n := range nodes {
		desired[n.ID] = c.desiredFor(n, links, res.Routes[n.ID], nodes)
	}

	digest := digestOf(desired)
	if digest != c.digest {
		c.version++
		c.digest = digest
		if err := c.store.Set("version", strconv.FormatInt(c.version, 10)); err != nil {
			return err
		}
	}
	c.compiled = res
	c.nextHop = res.NextHop
	c.desired = desired
	return nil
}

// desiredFor renders one node's complete configuration.
func (c *Controller) desiredFor(n store.Node, links []store.Link, routes []state.Route, all []store.Node) state.Node {
	byID := make(map[string]store.Node, len(all))
	for _, x := range all {
		byID[x.ID] = x
	}
	out := state.Node{Name: n.Name, Overlay: n.Overlay, Routes: routes}
	for _, l := range links {
		switch n.ID {
		case l.Initiator:
			// The initiator is the only end that dials, and the only end that
			// holds a NAT mapping open.
			out.Links = append(out.Links, state.Link{
				ID:            l.ID,
				PeerPublicKey: byID[l.Listener].PublicKey,
				ListenPort:    l.InitiatorPort,
				Endpoint:      l.Endpoint,
				Keepalive:     25,
				Transport:     l.TransportI,
				PeerTransport: hostOf(l.TransportL),
			})
		case l.Listener:
			// No endpoint and no keepalive: the listener learns where its peer
			// is from the first authenticated handshake, which is what lets a
			// node behind NAT participate with no port forwarding at all.
			out.Links = append(out.Links, state.Link{
				ID:            l.ID,
				PeerPublicKey: byID[l.Initiator].PublicKey,
				ListenPort:    l.ListenerPort,
				Transport:     l.TransportL,
				PeerTransport: hostOf(l.TransportI),
			})
		}
	}
	sort.Slice(out.Links, func(i, j int) bool { return out.Links[i].ID < out.Links[j].ID })
	return out
}

// DesiredFor returns a node's configuration and the version it belongs to.
func (c *Controller) DesiredFor(nodeID string) (int64, state.Node, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.desired[nodeID]
	return c.version, n, ok
}

// Compiled exposes the routing result for the console.
func (c *Controller) Compiled() (*compiler.Result, int64, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.compiled, c.version, c.problem
}

// ---------------------------------------------------------------- mutations

// JoinNode burns a one-time token and allocates the node's permanent identity.
func (c *Controller) JoinNode(token, name, publicKey string) (store.Node, string, error) {
	return c.JoinNodeWithPorts(token, name, publicKey, "51820-51899")
}

// JoinNodeWithPorts registers a node and its manually chosen inbound UDP range.
func (c *Controller) JoinNodeWithPorts(token, name, publicKey, listenPorts string) (store.Node, string, error) {
	portStart, portEnd, err := parsePortRange(listenPorts)
	if err != nil {
		return store.Node{}, "", err
	}
	if err := c.store.ConsumeJoinToken(hashToken(token)); err != nil {
		return store.Node{}, "", fmt.Errorf("join token is invalid, expired or already used")
	}
	idx, err := c.store.NextCounter("overlay")
	if err != nil {
		return store.Node{}, "", err
	}
	overlay, err := offsetAddr(overlayBase, idx)
	if err != nil {
		return store.Node{}, "", err
	}
	id, err := newID("n")
	if err != nil {
		return store.Node{}, "", err
	}
	nodeToken, tokenHash, err := newToken()
	if err != nil {
		return store.Node{}, "", err
	}
	n := store.Node{ID: id, Name: name, Overlay: overlay + "/32", PublicKey: publicKey, ListenPortStart: portStart, ListenPortEnd: portEnd}
	if err := c.store.CreateNode(n, tokenHash); err != nil {
		return store.Node{}, "", err
	}
	if err := c.Recompile(); err != nil {
		return n, nodeToken, nil // the node exists; routing catches up once links appear
	}
	return n, nodeToken, nil
}

// CreateLink adds a fiber. The caller picks who dials whom and supplies the
// address the listener is reachable at from the initiator's vantage point --
// an endpoint belongs to a link, not to a node, because the same machine looks
// different from different places on the network.
func (c *Controller) CreateLink(initiator, listener, endpoint, name string) (store.Link, error) {
	if initiator == listener {
		return store.Link{}, fmt.Errorf("a fiber needs two different nodes")
	}
	host, dialPort, err := splitEndpoint(endpoint)
	if err != nil {
		return store.Link{}, err
	}
	links, err := c.store.Links()
	if err != nil {
		return store.Link{}, err
	}
	for _, l := range links {
		if (l.Initiator == initiator && l.Listener == listener) ||
			(l.Initiator == listener && l.Listener == initiator) {
			return store.Link{}, fmt.Errorf("these two nodes already have a fiber (%s)", l.ID)
		}
	}
	nodes, err := c.store.Nodes()
	if err != nil {
		return store.Link{}, err
	}
	var listenerNode *store.Node
	for i := range nodes {
		if nodes[i].ID == listener {
			listenerNode = &nodes[i]
		}
	}
	if listenerNode == nil {
		return store.Link{}, fmt.Errorf("listener node does not exist")
	}
	listenerPort, err := allocateListenerPort(*listenerNode, links)
	if err != nil {
		return store.Link{}, err
	}

	idx, err := c.store.NextCounter("link")
	if err != nil {
		return store.Link{}, err
	}
	ti, err := offsetAddr(transportBase, (idx-1)*2)
	if err != nil {
		return store.Link{}, err
	}
	tl, err := offsetAddr(transportBase, (idx-1)*2+1)
	if err != nil {
		return store.Link{}, err
	}
	id, err := newID("l")
	if err != nil {
		return store.Link{}, err
	}
	// The listening port is selected only from the listener's own manually
	// declared range. The initiator binds port 0, so its source port is chosen by
	// the OS and needs no firewall rule or controller-side allocation.
	if dialPort == 0 {
		dialPort = listenerPort
	}
	l := store.Link{
		ID:            id,
		Name:          name,
		Initiator:     initiator,
		Listener:      listener,
		Endpoint:      fmt.Sprintf("%s:%d", host, dialPort),
		ListenerPort:  listenerPort,
		InitiatorPort: 0,
		TransportI:    ti + "/31",
		TransportL:    tl + "/31",
	}
	if err := c.store.CreateLink(l); err != nil {
		return store.Link{}, err
	}
	return l, c.Recompile()
}

func parsePortRange(s string) (int, int, error) {
	s = strings.TrimSpace(s)
	startText, endText, hasRange := strings.Cut(s, "-")
	if !hasRange {
		endText = startText
	}
	start, err := strconv.Atoi(strings.TrimSpace(startText))
	if err != nil || start < 1 || start > 65535 {
		return 0, 0, fmt.Errorf("invalid inbound UDP port range %q", s)
	}
	end, err := strconv.Atoi(strings.TrimSpace(endText))
	if err != nil || end < start || end > 65535 {
		return 0, 0, fmt.Errorf("invalid inbound UDP port range %q", s)
	}
	return start, end, nil
}

func allocateListenerPort(n store.Node, links []store.Link) (int, error) {
	used := map[int]bool{}
	for _, l := range links {
		if l.Listener == n.ID {
			used[l.ListenerPort] = true
		}
	}
	for p := n.ListenPortStart; p <= n.ListenPortEnd; p++ {
		if !used[p] {
			return p, nil
		}
	}
	return 0, fmt.Errorf("listener %s has exhausted its inbound UDP range %d-%d", n.Name, n.ListenPortStart, n.ListenPortEnd)
}

// RecordReports folds an agent's measurements in. Nothing is recompiled here:
// the background loop does that on a fixed cadence so a chatty network cannot
// turn every heartbeat into a full recompilation.
func (c *Controller) RecordReports(nodeID string, reports []api2LinkReport) error {
	for _, r := range reports {
		if err := c.store.RecordMetric(store.Metric{
			LinkID:       r.LinkID,
			NodeID:       nodeID,
			RTTms:        r.RTTms,
			HandshakeAge: r.HandshakeAge,
			Alive:        r.Alive,
			Endpoint:     r.Endpoint,
		}); err != nil {
			return err
		}
	}
	return nil
}

// api2LinkReport mirrors api.LinkReport, kept local to avoid an import cycle
// between the wire package and the controller.
type api2LinkReport struct {
	LinkID       string
	RTTms        float64
	HandshakeAge int64
	Alive        bool
	Endpoint     string
}

// ---------------------------------------------------------------- helpers

// linkHealth reduces both ends' reports to one weight and one up/down bit.
//
// The fiber counts as live if either end says so recently -- one end may be
// behind NAT and see the world differently -- and its cost is the higher of the
// two measurements, because a path is only as good as its worse direction.
func linkHealth(l store.Link, metrics []store.Metric) (rtt float64, up bool) {
	now := time.Now()
	for _, m := range metrics {
		if m.LinkID != l.ID {
			continue
		}
		if now.Sub(m.UpdatedAt) > reportFresh {
			continue // a stale report is not evidence of anything
		}
		if !m.Alive {
			continue
		}
		up = true
		if m.RTTms > rtt {
			rtt = m.RTTms
		}
	}
	if rtt < compiler.MinWeight {
		rtt = compiler.MinWeight
	}
	return rtt, up
}

// offsetAddr walks n addresses forward from a base, so pools stay dense and
// predictable without any allocator bookkeeping.
func offsetAddr(base string, n int) (string, error) {
	addr, err := netip.ParseAddr(base)
	if err != nil {
		return "", fmt.Errorf("parse pool base %q: %w", base, err)
	}
	for i := 0; i < n; i++ {
		addr = addr.Next()
		if !addr.IsValid() {
			return "", fmt.Errorf("address pool starting at %s is exhausted", base)
		}
	}
	return addr.String(), nil
}

func hostOf(cidr string) string {
	host, _, _ := strings.Cut(cidr, "/")
	return host
}

// splitEndpoint accepts "host" or "host:port". A missing port is returned as 0,
// meaning "use the port this fiber's listener was allocated".
func splitEndpoint(endpoint string) (host string, port int, err error) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return "", 0, fmt.Errorf("an address is required: where the initiator can reach the listener")
	}
	h, p, hasPort := strings.Cut(endpoint, ":")
	if h == "" {
		return "", 0, fmt.Errorf("address %q has no host part", endpoint)
	}
	if !hasPort {
		return h, 0, nil
	}
	port, err = strconv.Atoi(p)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("address %q has an invalid port", endpoint)
	}
	return h, port, nil
}

// digestOf hashes the published configuration so the version only advances when
// something a node would actually act on has changed. Without this, RTT noise
// would bump the version every few seconds and every agent would reapply
// constantly.
func digestOf(desired map[string]state.Node) string {
	ids := make([]string, 0, len(desired))
	for id := range desired {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	h := sha256.New()
	for _, id := range ids {
		raw, err := json.Marshal(desired[id])
		if err != nil {
			// Impossible for these types; treat as "changed" rather than panic.
			return time.Now().String()
		}
		h.Write([]byte(id))
		h.Write(raw)
	}
	return hex.EncodeToString(h.Sum(nil))
}
