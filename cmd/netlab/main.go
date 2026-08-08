// Command netlab is the M0 mechanism prototype.
//
// It has no controller, no database, no API and no UI. It takes a desired-state
// file and applies it, which is exactly what the agent will do from M1 onward.
// Its only job is to answer one question before a single line of controller code
// gets written: does the two-layer design actually forward packets, survive
// three hops, and let a next hop be repointed at runtime?
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"github.com/FengYuchen1314/sd-wan/internal/netcfg"
	"github.com/FengYuchen1314/sd-wan/internal/state"
	"github.com/FengYuchen1314/sd-wan/internal/wgdev"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "gen":
		err = gen(os.Args[2:])
	case "keygen":
		err = keygen(os.Args[2:])
	case "run":
		err = run(os.Args[2:])
	case "nexthop":
		err = nexthop(os.Args[2:])
	case "netem":
		err = netem(os.Args[2:])
	case "nat":
		err = nat(os.Args[2:])
	case "serve":
		err = serve(os.Args[2:])
	case "bench":
		err = bench(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "netlab:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  netlab gen <outdir>              generate the M0 topology
  netlab run <node.json>           apply desired state, hold the fibers up
  netlab nexthop <dst> <linkid>    repoint one destination at another fiber
  netlab netem <iface> <ms>        inject one-way delay on an interface
  netlab nat <out-iface>           masquerade outbound traffic (NAT gateway)
  netlab serve <addr>              TCP sink, for throughput checks
  netlab bench <addr> <megabytes>  TCP source, for throughput checks
`)
	os.Exit(2)
}

// keygen prints n private/public hex pairs on one line, for hand-written
// topologies in repro scripts.
func keygen(args []string) error {
	n := 1
	if len(args) == 1 {
		if _, err := fmt.Sscanf(args[0], "%d", &n); err != nil {
			return fmt.Errorf("parse count: %w", err)
		}
	}
	for i := 0; i < n; i++ {
		priv, pub, err := wgdev.GenerateKeypair()
		if err != nil {
			return err
		}
		fmt.Printf("%s %s ", priv.Hex(), pub.Hex())
	}
	fmt.Println()
	return nil
}

// ---------------------------------------------------------------- run

func run(args []string) error {
	if len(args) != 1 {
		usage()
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		return fmt.Errorf("read desired state: %w", err)
	}
	var n state.Node
	if err := json.Unmarshal(raw, &n); err != nil {
		return fmt.Errorf("parse desired state: %w", err)
	}

	if err := netcfg.EnableForwarding(); err != nil {
		return err
	}
	overlayIP, err := netcfg.SetupOverlay(n.Overlay)
	if err != nil {
		return err
	}

	// WG_LOG=verbose turns on wireguard-go's own tracing, which names the peer
	// and the reason for every dropped packet.
	logLevel := device.LogLevelError
	if os.Getenv("WG_LOG") == "verbose" {
		logLevel = device.LogLevelVerbose
	}

	var devices []*wgdev.Device
	defer func() {
		for _, d := range devices {
			d.Close()
		}
	}()
	for _, l := range n.Links {
		d, err := wgdev.Open(l, n.PrivateKey, logLevel)
		if err != nil {
			return err
		}
		devices = append(devices, d)
		if err := netcfg.SetupLink(l); err != nil {
			return err
		}
	}
	if err := netcfg.ApplyRoutes(n.Routes, overlayIP); err != nil {
		return err
	}

	fmt.Printf("%s up: overlay=%s fibers=%d routes=%d\n", n.Name, n.Overlay, len(n.Links), len(n.Routes))

	// SIGUSR1 dumps each fiber's WireGuard-level state: the peer's negotiated
	// endpoint and its rx/tx byte counters. Kernel interface counters only show
	// what entered the TUN; these show what actually crossed the wire, which is
	// the difference between "the kernel handed it over" and "it was sent".
	dump := make(chan os.Signal, 1)
	signal.Notify(dump, syscall.SIGUSR1)
	go func() {
		for range dump {
			for _, d := range devices {
				s, err := d.Status()
				if err != nil {
					fmt.Printf("STATUS %s %s: %v\n", n.Name, d.ID, err)
					continue
				}
				fmt.Printf("STATUS %s %s %s\n", n.Name, d.ID, summarize(s))
			}
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	return nil
}

// summarize flattens the IPC dump to the fields that matter for diagnosis.
func summarize(ipc string) string {
	keep := map[string]bool{
		"listen_port": true, "endpoint": true, "allowed_ip": true,
		"rx_bytes": true, "tx_bytes": true, "last_handshake_time_sec": true,
	}
	var out []string
	for _, line := range strings.Split(ipc, "\n") {
		k, _, ok := strings.Cut(line, "=")
		if ok && keep[k] {
			out = append(out, line)
		}
	}
	return strings.Join(out, " ")
}

// nexthop is a separate short-lived process on purpose: the forwarding table
// belongs to the network namespace, not to the process holding the fibers, so
// changing a route never touches a live tunnel.
func nexthop(args []string) error {
	if len(args) != 2 {
		usage()
	}
	if err := netcfg.SetNextHop(args[0], args[1]); err != nil {
		return err
	}
	fmt.Printf("next hop for %s is now %s\n", args[0], state.IfName(args[1]))
	return nil
}

// netem injects one-way delay on an interface, so the end-to-end test can make
// one fiber convincingly slower than another and watch routing react.
func netem(args []string) error {
	if len(args) != 2 {
		usage()
	}
	var ms int
	if _, err := fmt.Sscanf(args[1], "%d", &ms); err != nil {
		return fmt.Errorf("parse delay: %w", err)
	}
	if err := netcfg.SetLatency(args[0], ms); err != nil {
		return err
	}
	fmt.Printf("%s now delays egress by %dms\n", args[0], ms)
	return nil
}

// nat turns the current namespace into a masquerading gateway, so the testbed
// can put a node behind real address translation.
func nat(args []string) error {
	if len(args) != 1 {
		usage()
	}
	if err := netcfg.SetupMasquerade(args[0]); err != nil {
		return err
	}
	fmt.Printf("masquerading everything leaving %s\n", args[0])
	return nil
}

// ---------------------------------------------------------------- throughput

func serve(args []string) error {
	if len(args) != 1 {
		usage()
	}
	ln, err := net.Listen("tcp", args[0])
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	fmt.Println("sink listening on", args[0])
	for {
		c, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("accept: %w", err)
		}
		go func() {
			defer c.Close()
			io.Copy(io.Discard, c)
		}()
	}
}

func bench(args []string) error {
	if len(args) != 2 {
		usage()
	}
	var mb int
	if _, err := fmt.Sscanf(args[1], "%d", &mb); err != nil {
		return fmt.Errorf("parse size: %w", err)
	}
	c, err := net.DialTimeout("tcp", args[0], 10*time.Second)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer c.Close()

	buf := make([]byte, 64*1024)
	start := time.Now()
	for sent := 0; sent < mb*1024*1024; sent += len(buf) {
		if err := c.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
			return fmt.Errorf("set deadline: %w", err)
		}
		if _, err := c.Write(buf); err != nil {
			return fmt.Errorf("write after %d bytes: %w", sent, err)
		}
	}
	elapsed := time.Since(start)
	fmt.Printf("sent %dMB in %s (%.1f Mbit/s)\n", mb, elapsed.Round(time.Millisecond),
		float64(mb)*8/elapsed.Seconds())
	return nil
}

// ---------------------------------------------------------------- topology

// gen builds the M0 topology:
//
//	     l1(10ms)      l2(10ms)      l3(10ms)
//	A ------------ B ------------ C ------------ D
//	|                                            |
//	+---------------- l4 (120ms) ----------------+
//
// The chain A-B-C-D costs 30ms; the direct A-D fiber costs 120ms. So the
// shortest path between A and D is the *three-hop* one, which makes the
// difference between "routing works" and "it only ever used the direct link"
// impossible to confuse.
func gen(args []string) error {
	if len(args) != 1 {
		usage()
	}
	outdir := args[0]
	if err := os.MkdirAll(outdir, 0o755); err != nil {
		return fmt.Errorf("create outdir: %w", err)
	}

	names := []string{"A", "B", "C", "D"}
	underlay := map[string]string{"A": "100.0.0.10", "B": "100.0.0.20", "C": "100.0.0.30", "D": "100.0.0.40"}
	overlay := map[string]string{"A": "10.88.0.1/32", "B": "10.88.0.2/32", "C": "10.88.0.3/32", "D": "10.88.0.4/32"}

	priv := map[string]wgdev.Key{}
	pub := map[string]wgdev.Key{}
	for _, n := range names {
		pr, pb, err := wgdev.GenerateKeypair()
		if err != nil {
			return err
		}
		priv[n], pub[n] = pr, pb
	}

	// Each fiber: initiator, listener, the listener's UDP port, the initiator's
	// local port, the /31 base, and one-way latency per side.
	type fiber struct {
		id                     string
		initiator, listener    string
		listenerPort, initPort int
		transportBase          string
		latencyMs              int
	}
	fibers := []fiber{
		{"l1", "A", "B", 51001, 51101, "100.64.0.", 5},
		{"l2", "B", "C", 51002, 51102, "100.64.0.", 5},
		{"l3", "C", "D", 51003, 51103, "100.64.0.", 5},
		{"l4", "A", "D", 51004, 51104, "100.64.0.", 60},
	}
	// /31 per fiber: l1 -> .0/.1, l2 -> .2/.3, l3 -> .4/.5, l4 -> .6/.7
	transport := func(i, side int) string { return fmt.Sprintf("100.64.0.%d", i*2+side) }

	nodes := map[string]*state.Node{}
	for _, n := range names {
		nodes[n] = &state.Node{Name: n, Overlay: overlay[n], PrivateKey: priv[n].Hex()}
	}

	for i, f := range fibers {
		initAddr, lisAddr := transport(i, 0), transport(i, 1)
		// Initiator: dials the listener's underlay endpoint, keeps NAT warm.
		nodes[f.initiator].Links = append(nodes[f.initiator].Links, state.Link{
			ID:            f.id,
			PeerPublicKey: pub[f.listener].Hex(),
			ListenPort:    f.initPort,
			Endpoint:      fmt.Sprintf("%s:%d", underlay[f.listener], f.listenerPort),
			Keepalive:     25,
			Transport:     initAddr + "/31",
			PeerTransport: lisAddr,
			LatencyMs:     f.latencyMs,
		})
		// Listener: no endpoint, no keepalive -- it learns where the initiator
		// really is from the first authenticated handshake.
		nodes[f.listener].Links = append(nodes[f.listener].Links, state.Link{
			ID:            f.id,
			PeerPublicKey: pub[f.initiator].Hex(),
			ListenPort:    f.listenerPort,
			Transport:     lisAddr + "/31",
			PeerTransport: initAddr,
			LatencyMs:     f.latencyMs,
		})
	}

	// Forwarding tables, as the compiler would emit them for the cheap path:
	// everything between A and D rides the chain, not the slow direct fiber.
	routes := map[string][]state.Route{
		"A": {{Dst: "10.88.0.2/32", Dev: "l1"}, {Dst: "10.88.0.3/32", Dev: "l1"}, {Dst: "10.88.0.4/32", Dev: "l1"}},
		"B": {{Dst: "10.88.0.1/32", Dev: "l1"}, {Dst: "10.88.0.3/32", Dev: "l2"}, {Dst: "10.88.0.4/32", Dev: "l2"}},
		"C": {{Dst: "10.88.0.1/32", Dev: "l2"}, {Dst: "10.88.0.2/32", Dev: "l2"}, {Dst: "10.88.0.4/32", Dev: "l3"}},
		"D": {{Dst: "10.88.0.1/32", Dev: "l3"}, {Dst: "10.88.0.2/32", Dev: "l3"}, {Dst: "10.88.0.3/32", Dev: "l3"}},
	}
	for n, r := range routes {
		nodes[n].Routes = r
	}

	for _, n := range names {
		raw, err := json.MarshalIndent(nodes[n], "", "  ")
		if err != nil {
			return fmt.Errorf("encode %s: %w", n, err)
		}
		path := filepath.Join(outdir, n+".json")
		if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
		fmt.Println("wrote", path)
	}
	return nil
}
