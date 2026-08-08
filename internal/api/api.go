// Package api holds the wire types shared by the controller and the agent, so
// the two cannot drift apart without the compiler noticing.
package api

import "github.com/FengYuchen1314/sd-wan/internal/state"

// JoinRequest is sent once, by a brand-new node, carrying the one-time token
// from the console's install command.
type JoinRequest struct {
	Token       string `json:"token"`
	Name        string `json:"name"`
	PublicKey   string `json:"public_key"`   // hex; the private half never leaves the node
	ListenPorts string `json:"listen_ports"` // e.g. "51820-51899", reserved for inbound fibers
}

type JoinResponse struct {
	NodeID    string `json:"node_id"`
	NodeToken string `json:"node_token"` // long-lived bearer credential
	Overlay   string `json:"overlay"`
}

// LinkReport is one end's measurement of one fiber.
type LinkReport struct {
	LinkID       string  `json:"link_id"`
	RTTms        float64 `json:"rtt_ms"`
	HandshakeAge int64   `json:"handshake_age_sec"` // -1 when the fiber has never come up
	// Alive is the agent's own verdict: the fiber has a current handshake and is
	// answering probes. Reporting it explicitly means a dead peer is noticed in
	// seconds, rather than waiting out the several minutes it takes a WireGuard
	// handshake timestamp to go stale on its own.
	Alive bool `json:"alive"`
	// Endpoint is where this end currently sees its peer. On the listening end
	// of a link crossing NAT it is the translated address, learned by roaming.
	Endpoint string `json:"endpoint"`
}

// SyncRequest is the agent's heartbeat: what it has applied and what it sees.
type SyncRequest struct {
	AppliedVersion int64        `json:"applied_version"`
	Links          []LinkReport `json:"links"`
}

// SyncResponse is the reply: the node's complete desired state. There is no
// partial update -- the agent always receives the whole picture and diffs it
// locally, so a missed message cannot leave the network half-configured.
type SyncResponse struct {
	Version int64      `json:"version"`
	Node    state.Node `json:"node"`
}
