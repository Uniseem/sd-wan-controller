package controlserver

import (
	"path/filepath"
	"testing"

	"github.com/FengYuchen1314/sd-wan/internal/store"
)

// newTestController builds a controller over a real database with three nodes
// wired in a chain plus a direct A-D fiber, all reporting as live.
func newTestController(t *testing.T) (*Controller, *store.Store, map[string]string) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	ctl, err := NewController(s)
	if err != nil {
		t.Fatalf("new controller: %v", err)
	}
	ids := map[string]string{}
	for _, name := range []string{"A", "B", "C"} {
		if err := s.CreateJoinToken(hashToken("tok-"+name), joinTokenTTL); err != nil {
			t.Fatalf("mint token: %v", err)
		}
		n, _, err := ctl.JoinNode("tok-"+name, name, "aa"+name)
		if err != nil {
			t.Fatalf("join %s: %v", name, err)
		}
		ids[name] = n.ID
	}
	return ctl, s, ids
}

func mkLink(t *testing.T, ctl *Controller, s *store.Store, from, to string, rtt float64) string {
	t.Helper()
	l, err := ctl.CreateLink(from, to, "198.51.100.1:51820", "")
	if err != nil {
		t.Fatalf("create link: %v", err)
	}
	// Both ends report, as live agents would; without a fresh report the fiber
	// counts as down and never enters the graph.
	for _, node := range []string{from, to} {
		if err := s.RecordMetric(store.Metric{LinkID: l.ID, NodeID: node, RTTms: rtt, HandshakeAge: 5, Alive: true}); err != nil {
			t.Fatalf("record metric: %v", err)
		}
	}
	return l.ID
}

func nextHop(t *testing.T, ctl *Controller, from, to string) string {
	t.Helper()
	res, _, problem := ctl.Compiled()
	if problem != "" {
		t.Fatalf("controller is not publishing routes: %s", problem)
	}
	if res == nil {
		t.Fatal("nothing compiled")
	}
	return res.NextHop[from][to]
}

func TestPinChangesTheNextHopAndVersion(t *testing.T) {
	ctl, s, id := newTestController(t)
	slow := mkLink(t, ctl, s, id["A"], id["B"], 5)
	mkLink(t, ctl, s, id["B"], id["C"], 5)
	fast := mkLink(t, ctl, s, id["A"], id["C"], 1)
	if err := ctl.Recompile(); err != nil {
		t.Fatalf("recompile: %v", err)
	}

	if got := nextHop(t, ctl, id["A"], id["C"]); got != fast {
		t.Fatalf("A -> C automatically = %q, want the direct fiber %q", got, fast)
	}
	_, before, _ := ctl.Compiled()

	if err := s.SetPin(store.Pin{NodeID: id["A"], DstID: id["C"], LinkID: slow}); err != nil {
		t.Fatalf("set pin: %v", err)
	}
	if err := ctl.Recompile(); err != nil {
		t.Fatalf("recompile after pin: %v", err)
	}

	if got := nextHop(t, ctl, id["A"], id["C"]); got != slow {
		t.Errorf("A -> C after pinning = %q, want the pinned fiber %q", got, slow)
	}
	if _, after, _ := ctl.Compiled(); after == before {
		t.Errorf("version stayed at %d after a pin changed routing; agents would never fetch it", after)
	}
	// The published desired state, not just the internal map, has to change --
	// that is the only thing an agent ever sees.
	_, desired, ok := ctl.DesiredFor(id["A"])
	if !ok {
		t.Fatal("no desired state for A")
	}
	for _, r := range desired.Routes {
		if r.Dst == "10.88.0.3/32" && r.Dev != slow {
			t.Errorf("A's published route to C uses %q, want the pinned %q", r.Dev, slow)
		}
	}
}

func TestPinCreatingALoopIsRejected(t *testing.T) {
	ctl, s, id := newTestController(t)
	ab := mkLink(t, ctl, s, id["A"], id["B"], 5)
	mkLink(t, ctl, s, id["B"], id["C"], 5)
	mkLink(t, ctl, s, id["A"], id["C"], 1)
	if err := ctl.Recompile(); err != nil {
		t.Fatalf("recompile: %v", err)
	}

	// A sends C-bound traffic to B, and B sends it straight back to A.
	if err := s.SetPin(store.Pin{NodeID: id["A"], DstID: id["C"], LinkID: ab}); err != nil {
		t.Fatalf("set pin: %v", err)
	}
	if err := s.SetPin(store.Pin{NodeID: id["B"], DstID: id["C"], LinkID: ab}); err != nil {
		t.Fatalf("set pin: %v", err)
	}
	if err := ctl.Recompile(); err == nil {
		t.Fatal("a pair of pins forming a forwarding loop was accepted")
	}
}

func TestDeletingALinkRemovesItFromPublishedRoutes(t *testing.T) {
	ctl, s, id := newTestController(t)
	mkLink(t, ctl, s, id["A"], id["B"], 5)
	mkLink(t, ctl, s, id["B"], id["C"], 5)
	direct := mkLink(t, ctl, s, id["A"], id["C"], 1)
	if err := ctl.Recompile(); err != nil {
		t.Fatalf("recompile: %v", err)
	}
	if got := nextHop(t, ctl, id["A"], id["C"]); got != direct {
		t.Fatalf("A -> C = %q, want %q", got, direct)
	}

	if err := s.DeleteLink(direct); err != nil {
		t.Fatalf("delete link: %v", err)
	}
	if err := ctl.Recompile(); err != nil {
		t.Fatalf("recompile after delete: %v", err)
	}
	if got := nextHop(t, ctl, id["A"], id["C"]); got == direct {
		t.Error("A -> C still routes over the deleted fiber")
	}
	_, desired, _ := ctl.DesiredFor(id["A"])
	for _, l := range desired.Links {
		if l.ID == direct {
			t.Error("the deleted fiber is still in A's published configuration")
		}
	}
}

func TestDownLinkDropsOutOfRouting(t *testing.T) {
	ctl, s, id := newTestController(t)
	mkLink(t, ctl, s, id["A"], id["B"], 5)
	mkLink(t, ctl, s, id["B"], id["C"], 5)
	direct := mkLink(t, ctl, s, id["A"], id["C"], 1)
	if err := ctl.Recompile(); err != nil {
		t.Fatalf("recompile: %v", err)
	}

	// Both ends stop being able to reach each other over that fiber.
	for _, node := range []string{id["A"], id["C"]} {
		if err := s.RecordMetric(store.Metric{
			LinkID: direct, NodeID: node, RTTms: 1, HandshakeAge: 400, Alive: false,
		}); err != nil {
			t.Fatalf("record metric: %v", err)
		}
	}
	if err := ctl.Recompile(); err != nil {
		t.Fatalf("recompile: %v", err)
	}
	if got := nextHop(t, ctl, id["A"], id["C"]); got == direct {
		t.Error("routing still uses a fiber whose handshake has gone stale")
	}
}

func TestListenerPortRangeIsAllocatedOnlyToListeners(t *testing.T) {
	ctl, s, id := newTestController(t)
	if err := s.CreateJoinToken(hashToken("tok-D"), joinTokenTTL); err != nil {
		t.Fatal(err)
	}
	d, _, err := ctl.JoinNodeWithPorts("tok-D", "D", "aaD", "53000-53001")
	if err != nil {
		t.Fatalf("join D: %v", err)
	}
	first, err := ctl.CreateLink(id["A"], d.ID, "198.51.100.4", "")
	if err != nil {
		t.Fatalf("first link: %v", err)
	}
	second, err := ctl.CreateLink(id["B"], d.ID, "198.51.100.4", "")
	if err != nil {
		t.Fatalf("second link: %v", err)
	}
	if first.ListenerPort != 53000 || second.ListenerPort != 53001 {
		t.Fatalf("listener ports = %d,%d; want 53000,53001", first.ListenerPort, second.ListenerPort)
	}
	if first.InitiatorPort != 0 || second.InitiatorPort != 0 {
		t.Fatalf("initiator ports = %d,%d; initiators must use OS-selected ports", first.InitiatorPort, second.InitiatorPort)
	}
	if _, err := ctl.CreateLink(id["C"], d.ID, "198.51.100.4", ""); err == nil {
		t.Fatal("third listener link unexpectedly fit in an exhausted range")
	}
}

func TestJoinRejectsInvalidInboundPortRange(t *testing.T) {
	ctl, s, _ := newTestController(t)
	if err := s.CreateJoinToken(hashToken("bad-range"), joinTokenTTL); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ctl.JoinNodeWithPorts("bad-range", "D", "aaD", "53002-53001"); err == nil {
		t.Fatal("reversed port range was accepted")
	}
}
