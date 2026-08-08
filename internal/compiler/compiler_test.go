package compiler

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// The topology the testbed also runs, so the compiler and the live network are
// reasoning about the same shape:
//
//	     l1(10)      l2(10)      l3(10)
//	A ---------- B ---------- C ---------- D
//	|                                      |
//	+------------- l4 (120) ---------------+
func chainTopology() ([]Node, []Link) {
	nodes := []Node{
		{ID: "a", Name: "A", Overlay: "10.88.0.1/32"},
		{ID: "b", Name: "B", Overlay: "10.88.0.2/32"},
		{ID: "c", Name: "C", Overlay: "10.88.0.3/32"},
		{ID: "d", Name: "D", Overlay: "10.88.0.4/32"},
	}
	links := []Link{
		{ID: "l1", A: "a", B: "b", RTTms: 10, Up: true},
		{ID: "l2", A: "b", B: "c", RTTms: 10, Up: true},
		{ID: "l3", A: "c", B: "d", RTTms: 10, Up: true},
		{ID: "l4", A: "a", B: "d", RTTms: 120, Up: true},
	}
	return nodes, links
}

func compile(t *testing.T, nodes []Node, links []Link, pins []Pin, prev map[string]map[string]string) *Result {
	t.Helper()
	res, err := Compile(nodes, links, pins, prev, DefaultHysteresis)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return res
}

func TestPrefersCheapChainOverSlowDirectLink(t *testing.T) {
	nodes, links := chainTopology()
	res := compile(t, nodes, links, nil, nil)

	if got := res.NextHop["a"]["d"]; got != "l1" {
		t.Errorf("A -> D next hop = %q, want l1 (the 30ms chain, not the 120ms direct fiber)", got)
	}
	if got := res.Cost["a"]["d"]; got != 30 {
		t.Errorf("A -> D cost = %v, want 30", got)
	}
	if got := res.NextHop["d"]["a"]; got != "l3" {
		t.Errorf("D -> A next hop = %q, want l3", got)
	}
	if got := res.NextHop["b"]["d"]; got != "l2" {
		t.Errorf("B -> D next hop = %q, want l2", got)
	}
}

func TestRoutesCarryOverlayPrefixes(t *testing.T) {
	nodes, links := chainTopology()
	res := compile(t, nodes, links, nil, nil)

	want := map[string]string{"10.88.0.2/32": "l1", "10.88.0.3/32": "l1", "10.88.0.4/32": "l1"}
	if len(res.Routes["a"]) != len(want) {
		t.Fatalf("A has %d routes, want %d", len(res.Routes["a"]), len(want))
	}
	for _, r := range res.Routes["a"] {
		if want[r.Dst] != r.Dev {
			t.Errorf("route %s -> %s, want %s", r.Dst, r.Dev, want[r.Dst])
		}
	}
}

func TestPinOverridesTheCheapPath(t *testing.T) {
	nodes, links := chainTopology()
	res := compile(t, nodes, links, []Pin{{Node: "a", Dst: "d", Link: "l4"}}, nil)

	if got := res.NextHop["a"]["d"]; got != "l4" {
		t.Errorf("pinned A -> D = %q, want l4", got)
	}
	// The pin is one-sided, so the return path keeps using the chain. Asymmetry
	// is a supported outcome, not an error.
	if got := res.NextHop["d"]["a"]; got != "l3" {
		t.Errorf("D -> A = %q, want l3 (unchanged by a one-sided pin)", got)
	}
}

func TestPinIsNotDamped(t *testing.T) {
	nodes, links := chainTopology()
	prev := map[string]map[string]string{"a": {"d": "l1"}}
	// l4 is far worse than the chain, so hysteresis would normally keep l1.
	res := compile(t, nodes, links, []Pin{{Node: "a", Dst: "d", Link: "l4"}}, prev)

	if got := res.NextHop["a"]["d"]; got != "l4" {
		t.Errorf("pinned A -> D = %q, want l4: an explicit instruction must not be damped", got)
	}
}

func TestRejectsRoutingLoop(t *testing.T) {
	nodes, links := chainTopology()
	// A sends traffic for D to B, and B sends it straight back to A.
	pins := []Pin{
		{Node: "a", Dst: "d", Link: "l1"},
		{Node: "b", Dst: "d", Link: "l1"},
	}
	_, err := Compile(nodes, links, pins, nil, DefaultHysteresis)
	if err == nil {
		t.Fatal("Compile accepted a next-hop loop; it must refuse the whole snapshot")
	}
	if !strings.Contains(err.Error(), "loop") {
		t.Errorf("error = %v, want it to name the loop", err)
	}
}

func TestRejectsPinOnUnrelatedOrDownLink(t *testing.T) {
	nodes, links := chainTopology()
	for _, tc := range []struct {
		name string
		pin  Pin
		want string
	}{
		{"link does not touch the node", Pin{Node: "a", Dst: "d", Link: "l2"}, "does not touch"},
		{"unknown link", Pin{Node: "a", Dst: "d", Link: "nope"}, "unknown link"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile(nodes, links, []Pin{tc.pin}, nil, DefaultHysteresis)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestReroutesAroundADownLink(t *testing.T) {
	nodes, links := chainTopology()
	links[1].Up = false // B-C dies, so the chain is cut
	res := compile(t, nodes, links, nil, nil)

	if got := res.NextHop["a"]["d"]; got != "l4" {
		t.Errorf("A -> D = %q, want l4 once the chain is broken", got)
	}
	// B can still be reached the short way; C is now only reachable the long way.
	if got := res.NextHop["a"]["c"]; got != "l4" {
		t.Errorf("A -> C = %q, want l4 (A -> D -> C)", got)
	}
}

func TestIsolatedNodeIsReportedNotHidden(t *testing.T) {
	nodes, links := chainTopology()
	nodes = append(nodes, Node{ID: "e", Name: "E", Overlay: "10.88.0.5/32"})
	res := compile(t, nodes, links, nil, nil)

	if len(res.Unreachable) == 0 {
		t.Fatal("a node with no fibers must show up in Unreachable")
	}
	if _, ok := res.NextHop["a"]["e"]; ok {
		t.Error("A should have no route to an unreachable node")
	}
}

func TestHysteresisIgnoresJitterButFollowsRealChange(t *testing.T) {
	nodes, links := chainTopology()
	prev := map[string]map[string]string{"a": {"d": "l1"}}

	// The direct fiber improves to 29ms: better than the 30ms chain, but not by
	// enough to be worth rewriting forwarding tables over.
	links[3].RTTms = 29
	res := compile(t, nodes, links, nil, prev)
	if got := res.NextHop["a"]["d"]; got != "l1" {
		t.Errorf("A -> D = %q, want l1: a 1ms gain must not move an installed route", got)
	}

	// The direct fiber drops to 5ms: a genuine improvement, so take it.
	links[3].RTTms = 5
	res = compile(t, nodes, links, nil, prev)
	if got := res.NextHop["a"]["d"]; got != "l4" {
		t.Errorf("A -> D = %q, want l4: a six-fold improvement must be adopted", got)
	}
}

func TestDeterministicAcrossRuns(t *testing.T) {
	nodes, links := chainTopology()
	// Two equal-cost paths from A to C: via B (20) or via D (120+10). Not equal,
	// so make them equal to force the tie-break.
	links[3].RTTms = 10 // A-D now 10, so A->D->C is 20, same as A->B->C
	first := compile(t, nodes, links, nil, nil)
	for i := 0; i < 20; i++ {
		again := compile(t, nodes, links, nil, nil)
		if again.NextHop["a"]["c"] != first.NextHop["a"]["c"] {
			t.Fatalf("tie-break is not deterministic: %q then %q",
				first.NextHop["a"]["c"], again.NextHop["a"]["c"])
		}
	}
}

func TestEveryNodeReachesEveryOtherNode(t *testing.T) {
	nodes, links := chainTopology()
	res := compile(t, nodes, links, nil, nil)
	for _, from := range nodes {
		for _, to := range nodes {
			if from.ID == to.ID {
				continue
			}
			if _, ok := res.NextHop[from.ID][to.ID]; !ok {
				t.Errorf("%s has no route to %s", from.Name, to.Name)
			}
		}
	}
}

// TestRandomGraphsPreserveForwardingInvariants is a property test over a fixed
// seed. The hand-written cases above explain particular routing decisions;
// this one makes sure a surprising shape -- an isolated island, equal-cost
// diamonds, a dense mesh, or many down fibers -- can never turn a published
// next hop into a cycle or a hop across a nonexistent fiber.
func TestRandomGraphsPreserveForwardingInvariants(t *testing.T) {
	rng := rand.New(rand.NewSource(0x5d1a))
	for trial := 0; trial < 300; trial++ {
		n := 2 + rng.Intn(9)
		nodes := make([]Node, n)
		for i := range nodes {
			nodes[i] = Node{
				ID:      fmt.Sprintf("n%d", i),
				Name:    fmt.Sprintf("N%d", i),
				Overlay: fmt.Sprintf("10.88.%d.%d/32", trial/250, i+1),
			}
		}

		var links []Link
		for a := 0; a < n; a++ {
			for b := a + 1; b < n; b++ {
				if rng.Intn(100) >= 38 {
					continue
				}
				links = append(links, Link{
					ID:    fmt.Sprintf("l%d_%d_%d", trial, a, b),
					A:     nodes[a].ID,
					B:     nodes[b].ID,
					RTTms: rng.Float64() * 250,
					Up:    rng.Intn(100) >= 25,
				})
			}
		}

		res, err := Compile(nodes, links, nil, nil, DefaultHysteresis)
		if err != nil {
			t.Fatalf("trial %d: Compile returned %v for an unpinned graph", trial, err)
		}
		byLink := make(map[string]Link, len(links))
		for _, l := range links {
			byLink[l.ID] = l
		}
		for _, from := range nodes {
			for _, dst := range nodes {
				if from.ID == dst.ID {
					continue
				}
				cur := from.ID
				seen := map[string]bool{cur: true}
				for cur != dst.ID {
					linkID, ok := res.NextHop[cur][dst.ID]
					if !ok {
						break // unreachable is valid; a bad route is not.
					}
					l, ok := byLink[linkID]
					if !ok || !l.Up || (l.A != cur && l.B != cur) {
						t.Fatalf("trial %d: %s -> %s uses invalid next hop %q at %s", trial, from.ID, dst.ID, linkID, cur)
					}
					cur = otherEnd(l, cur)
					if seen[cur] {
						t.Fatalf("trial %d: %s -> %s loops at %s", trial, from.ID, dst.ID, cur)
					}
					seen[cur] = true
				}
			}
		}
	}
}
