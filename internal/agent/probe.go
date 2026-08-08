package agent

import (
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// probeRTT measures one fiber by pinging the far end of its transport /31.
//
// Probing the transport address rather than the peer's overlay address is what
// makes the measurement mean "this fiber", independent of every routing decision
// in the system. A multi-hop overlay ping would measure whichever path routing
// happened to pick, and feeding that back into the routing metric is a loop.
func probeRTT(peer string, timeout time.Duration) (time.Duration, error) {
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return 0, fmt.Errorf("open icmp socket: %w", err)
	}
	defer conn.Close()

	id := os.Getpid() & 0xffff
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{ID: id, Seq: 1, Data: []byte("sdwan-probe")},
	}
	wire, err := msg.Marshal(nil)
	if err != nil {
		return 0, fmt.Errorf("encode echo request: %w", err)
	}
	dst := &net.IPAddr{IP: net.ParseIP(peer)}
	if dst.IP == nil {
		return 0, fmt.Errorf("bad peer address %q", peer)
	}

	start := time.Now()
	if _, err := conn.WriteTo(wire, dst); err != nil {
		return 0, fmt.Errorf("send echo request: %w", err)
	}
	deadline := start.Add(timeout)
	if err := conn.SetReadDeadline(deadline); err != nil {
		return 0, fmt.Errorf("set read deadline: %w", err)
	}

	buf := make([]byte, 1500)
	// A raw ICMP socket sees every ICMP packet on the host, so keep reading
	// until our own echo reply shows up or the deadline passes.
	for time.Now().Before(deadline) {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return 0, fmt.Errorf("no reply from %s: %w", peer, err)
		}
		if from.String() != dst.IP.String() {
			continue
		}
		reply, err := icmp.ParseMessage(ipv4.ICMPTypeEchoReply.Protocol(), buf[:n])
		if err != nil {
			continue
		}
		echo, ok := reply.Body.(*icmp.Echo)
		if !ok || reply.Type != ipv4.ICMPTypeEchoReply || echo.ID != id || echo.Seq != 1 {
			continue
		}
		return time.Since(start), nil
	}
	return 0, fmt.Errorf("no reply from %s within %s", peer, timeout)
}

// ewma smooths a fiber's latency. Routing decisions are damped downstream too,
// but smoothing here keeps a single unlucky packet from ever being presented as
// the link's cost.
type ewma struct {
	value float64
	set   bool
}

const ewmaAlpha = 0.3

func (e *ewma) observe(sample float64) float64 {
	if !e.set {
		e.value, e.set = sample, true
		return e.value
	}
	e.value = ewmaAlpha*sample + (1-ewmaAlpha)*e.value
	return e.value
}
