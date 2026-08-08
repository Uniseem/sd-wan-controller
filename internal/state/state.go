// Package state defines the desired-state schema that the controller compiles
// and every agent applies. M0 hardcodes these structures in the testbed; from
// M3 onward the controller emits exactly this JSON over HTTPS.
package state

// MTU is fixed network-wide. See DESIGN.md §1: the user accepted the throughput
// loss in exchange for deleting every path-MTU code path. 1280 is the IPv6
// minimum MTU and fits inside any real-world underlay.
const MTU = 1280

// Node is one node's complete desired state.
type Node struct {
	Name string `json:"name"`
	// Overlay is the node's permanent L2 identity, e.g. "10.88.0.1/32".
	// It lives on dummy0 and never changes as links come and go.
	Overlay string `json:"overlay"`
	// PrivateKey is hex-encoded. One keypair per node, reused on every one of
	// its WireGuard interfaces; peers are distinguished per-device.
	PrivateKey string  `json:"private_key"`
	Links      []Link  `json:"links"`
	Routes     []Route `json:"routes"`
}

// Link is one WireGuard "fiber": exactly one interface, one UDP port, one peer,
// AllowedIPs pinned to 0.0.0.0/0. It carries packets and takes no part in
// routing decisions.
type Link struct {
	ID            string `json:"id"`
	PeerPublicKey string `json:"peer_public_key"`
	// ListenPort is this end's UDP port. Both ends listen; only the initiator
	// dials, so the listener's port is the one that must be reachable.
	ListenPort int `json:"listen_port"`
	// Endpoint is set on the initiator only. The listener leaves it empty and
	// learns the initiator's real source address via authenticated roaming --
	// which is what makes a node behind NAT work with no port forwarding.
	Endpoint string `json:"endpoint,omitempty"`
	// Keepalive is 25s on the initiator, 0 on the listener.
	Keepalive int `json:"keepalive,omitempty"`
	// Transport is this end's address inside the link's /31, e.g.
	// "100.64.0.0/31". Its only job is per-link liveness and RTT probing:
	// pinging PeerTransport tests this one fiber and nothing else.
	Transport     string `json:"transport"`
	PeerTransport string `json:"peer_transport"`
	// LatencyMs injects one-way delay on this interface. Testbed only; the
	// controller never sets it.
	LatencyMs int `json:"latency_ms,omitempty"`
}

// Route is one L2 forwarding entry. Dev names a Link.ID -- because each link is
// its own point-to-point interface with a single peer, naming the interface is
// the same as naming the next hop, and no gateway address is needed.
//
// This is the object the console edits when you override a next hop.
type Route struct {
	Dst string `json:"dst"`
	Dev string `json:"dev"`
}

// IfName is the kernel interface name for a link.
func IfName(linkID string) string { return "wg-" + linkID }
