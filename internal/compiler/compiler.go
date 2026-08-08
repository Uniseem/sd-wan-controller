// Package compiler turns a link graph plus manual overrides into one forwarding
// table per node.
//
// It is a pure function over plain values: no database, no network, no clock.
// That is deliberate -- routing is the part of the system where a mistake is
// invisible until packets are already being dropped in a kernel somewhere, so it
// is the part that has to be provable on a laptop.
package compiler

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/FengYuchen1314/sd-wan/internal/state"
)

// Node is a routing vertex.
type Node struct {
	ID      string
	Name    string
	Overlay string // "10.88.0.7/32"
}

// Link is an edge: one WireGuard fiber between two nodes.
type Link struct {
	ID    string
	A, B  string  // node IDs; direction here is irrelevant to routing
	RTTms float64 // measured round trip; the edge weight
	Up    bool
}

// Pin is a manual next-hop override: "traffic at Node destined for Dst leaves
// over Link". This is the console control the whole design exists to provide.
type Pin struct {
	Node string
	Dst  string
	Link string
}

// Result is one compilation.
type Result struct {
	// Routes is the forwarding table per node ID, ready to hand to an agent.
	Routes map[string][]state.Route
	// NextHop is node -> destination -> link ID, kept for the console and as the
	// baseline the next compilation damps against.
	NextHop map[string]map[string]string
	// Cost is node -> destination -> total path RTT, shown in the console.
	Cost map[string]map[string]float64
	// Unreachable lists node pairs with no path, which is normal while a node
	// is being attached and worth surfacing rather than hiding.
	Unreachable []string
}

// edge is one direction of a live fiber in the adjacency map.
type edge struct {
	link   string
	to     string
	weight float64
}

// MinWeight keeps a sub-millisecond LAN fiber from having zero cost, so paths
// stay comparable and a chain of fast hops still loses to a single fast hop.
const MinWeight = 1.0

// Hysteresis: an automatically chosen route only moves when the new path is at
// least this much cheaper than the one already installed. Without it, ordinary
// RTT jitter rewrites forwarding tables across the whole network continuously.
const DefaultHysteresis = 0.8

// Compile produces every node's forwarding table.
//
// prev is the currently installed NextHop map, used for damping; pass nil on
// the first compilation. An error means the result is unsafe to publish -- the
// caller must keep serving the previous snapshot.
func Compile(nodes []Node, links []Link, pins []Pin, prev map[string]map[string]string, hysteresis float64) (*Result, error) {
	if hysteresis <= 0 || hysteresis > 1 {
		hysteresis = DefaultHysteresis
	}
	byID := make(map[string]Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}

	// Adjacency, live links only. A down fiber is simply not an edge, which is
	// what makes "reroute around a dead node" fall out of the same code path as
	// ordinary shortest-path selection.
	adj := make(map[string][]edge, len(nodes))
	linkByID := make(map[string]Link, len(links))
	for _, l := range links {
		linkByID[l.ID] = l
		if !l.Up {
			continue
		}
		if _, ok := byID[l.A]; !ok {
			return nil, fmt.Errorf("link %s references unknown node %s", l.ID, l.A)
		}
		if _, ok := byID[l.B]; !ok {
			return nil, fmt.Errorf("link %s references unknown node %s", l.ID, l.B)
		}
		w := math.Max(l.RTTms, MinWeight)
		adj[l.A] = append(adj[l.A], edge{l.ID, l.B, w})
		adj[l.B] = append(adj[l.B], edge{l.ID, l.A, w})
	}

	res := &Result{
		Routes:  make(map[string][]state.Route, len(nodes)),
		NextHop: make(map[string]map[string]string, len(nodes)),
		Cost:    make(map[string]map[string]float64, len(nodes)),
	}
	for _, n := range nodes {
		res.NextHop[n.ID] = map[string]string{}
		res.Cost[n.ID] = map[string]float64{}
	}

	pinned := make(map[string]string, len(pins)) // "node|dst" -> link
	for _, p := range pins {
		pinned[p.Node+"|"+p.Dst] = p.Link
	}

	// One shortest-path tree per destination. Running it from the destination
	// rather than the source is what makes each node's next hop fall out
	// directly, and it is why paths may legitimately differ per direction.
	for _, dst := range nodes {
		dist, via := dijkstra(dst.ID, nodes, adj)
		for _, n := range nodes {
			if n.ID == dst.ID {
				continue
			}
			chosen, ok := via[n.ID]
			cost := dist[n.ID]
			if !ok {
				chosen, cost = "", math.Inf(1)
			}
			// Damping applies only to automatic choices: a pin is an explicit
			// instruction and must take effect immediately.
			if p, isPinned := pinned[n.ID+"|"+dst.ID]; isPinned {
				l, exists := linkByID[p]
				switch {
				case !exists:
					return nil, fmt.Errorf("pin %s -> %s names unknown link %s", n.ID, dst.ID, p)
				case !l.Up:
					return nil, fmt.Errorf("pin %s -> %s uses link %s, which is down", n.ID, dst.ID, p)
				case l.A != n.ID && l.B != n.ID:
					return nil, fmt.Errorf("pin %s -> %s uses link %s, which does not touch that node", n.ID, dst.ID, p)
				}
				chosen = p
			} else if old, had := prev[n.ID][dst.ID]; had && old != chosen {
				if keepOld(old, cost, n.ID, dist, adj, hysteresis) {
					chosen = old
					cost = edgeWeight(adj, n.ID, old) + dist[otherEnd(linkByID[old], n.ID)]
				}
			}
			if chosen == "" {
				res.Unreachable = append(res.Unreachable, fmt.Sprintf("%s -> %s", name(byID, n.ID), name(byID, dst.ID)))
				continue
			}
			res.NextHop[n.ID][dst.ID] = chosen
			res.Cost[n.ID][dst.ID] = cost
		}
	}

	if err := validateNoLoops(nodes, byID, linkByID, res.NextHop); err != nil {
		return nil, err
	}

	for _, n := range nodes {
		var routes []state.Route
		for dstID, linkID := range res.NextHop[n.ID] {
			routes = append(routes, state.Route{Dst: byID[dstID].Overlay, Dev: linkID})
		}
		sort.Slice(routes, func(i, j int) bool { return routes[i].Dst < routes[j].Dst })
		res.Routes[n.ID] = routes
	}
	sort.Strings(res.Unreachable)
	return res, nil
}

// keepOld reports whether an already-installed route should survive rather than
// flip to a marginally cheaper alternative.
func keepOld(old string, candidateCost float64, node string,
	dist map[string]float64, adj map[string][]edge, hysteresis float64) bool {
	oldCost := math.Inf(1)
	for _, e := range adj[node] {
		if e.link == old {
			if d, ok := dist[e.to]; ok {
				oldCost = e.weight + d
			}
		}
	}
	if math.IsInf(oldCost, 1) {
		return false // the old fiber is gone or leads nowhere; take the new one
	}
	return candidateCost > oldCost*hysteresis
}

func edgeWeight(adj map[string][]edge, node, link string) float64 {
	for _, e := range adj[node] {
		if e.link == link {
			return e.weight
		}
	}
	return math.Inf(1)
}

func otherEnd(l Link, node string) string {
	if l.A == node {
		return l.B
	}
	return l.A
}

func name(byID map[string]Node, id string) string {
	if n, ok := byID[id]; ok && n.Name != "" {
		return n.Name
	}
	return id
}

// validateNoLoops walks the next-hop pointers for every (node, destination) and
// refuses the whole compilation if any of them cycles.
//
// Per-node overrides make loops genuinely reachable: pin A's route to D at B and
// B's route to D at A and packets ping-pong. IP TTL keeps that from melting the
// network, but a forwarding loop is never what anyone meant, so it is rejected
// here rather than discovered later in a traceroute.
func validateNoLoops(nodes []Node, byID map[string]Node, linkByID map[string]Link,
	nextHop map[string]map[string]string) error {
	for _, dst := range nodes {
		for _, start := range nodes {
			if start.ID == dst.ID {
				continue
			}
			seen := map[string]bool{start.ID: true}
			cur := start.ID
			var path []string
			for cur != dst.ID {
				linkID, ok := nextHop[cur][dst.ID]
				if !ok {
					break // unreachable, already reported
				}
				path = append(path, name(byID, cur))
				cur = otherEnd(linkByID[linkID], cur)
				if seen[cur] {
					return fmt.Errorf("routing loop to %s: %s -> %s (revisited)",
						name(byID, dst.ID), strings.Join(path, " -> "), name(byID, cur))
				}
				seen[cur] = true
			}
		}
	}
	return nil
}
