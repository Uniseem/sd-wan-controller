// Package netcfg owns the L2 plane: overlay address, per-fiber transport
// addresses, MTU, and the kernel forwarding table. Everything here goes through
// netlink -- no shelling out to `ip`, because the production hosts are not
// guaranteed to have a usable iproute2 and neither does the testbed.
package netcfg

import (
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/FengYuchen1314/sd-wan/internal/state"
)

// OverlayDevice is the dummy interface holding the node's permanent /32.
// Keeping the identity off the fibers is what lets links come and go without
// the node's address ever changing.
const OverlayDevice = "overlay0"

// ifPrefix is the name prefix every fiber interface carries, and the marker that
// tells route cleanup which entries belong to this system.
const ifPrefix = "wg-"

// transportPool is the range fiber /31s are drawn from; routes into it are owned
// by SetupLink rather than by the forwarding table.
var transportPool = mustCIDR("100.64.0.0/10")

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic("netcfg: bad built-in CIDR " + s + ": " + err.Error())
	}
	return n
}

// EnableForwarding turns the node into a router. Without this, a transit node
// silently drops every packet it is supposed to relay -- and the symptom is an
// indistinguishable "ping doesn't work".
//
// It also disables reverse-path filtering. Asymmetric paths are a deliberate
// feature here: a per-node next-hop override can send traffic out one fiber
// while the return half comes back over another. Strict rp_filter (1), which
// several distributions ship by default, drops that return half in the kernel
// before any counter a person is likely to look at.
func EnableForwarding() error {
	if err := sysctl("ipv4/ip_forward", "1"); err != nil {
		return err
	}
	for _, scope := range []string{"all", "default"} {
		if err := sysctl("ipv4/conf/"+scope+"/rp_filter", "0"); err != nil {
			return err
		}
	}
	return nil
}

func sysctl(path, value string) error {
	full := "/proc/sys/net/" + path
	if err := os.WriteFile(full, []byte(value+"\n"), 0o644); err != nil {
		return fmt.Errorf("set %s=%s: %w", full, value, err)
	}
	return nil
}

// SetupOverlay creates overlay0, assigns the node's permanent /32 and returns
// it, since every route the node installs uses it as the preferred source.
func SetupOverlay(cidr string) (net.IP, error) {
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		return nil, fmt.Errorf("parse overlay address %q: %w", cidr, err)
	}
	link, err := netlink.LinkByName(OverlayDevice)
	if err != nil {
		dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: OverlayDevice}}
		if err := netlink.LinkAdd(dummy); err != nil {
			return nil, fmt.Errorf("create %s: %w", OverlayDevice, err)
		}
		link = dummy
	}
	if err := netlink.AddrReplace(link, addr); err != nil {
		return nil, fmt.Errorf("assign %s to %s: %w", cidr, OverlayDevice, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return nil, fmt.Errorf("bring up %s: %w", OverlayDevice, err)
	}
	return addr.IP, nil
}

// SetupLink brings a fiber's kernel interface up: MTU, transport address, and
// optional testbed latency.
func SetupLink(l state.Link) error {
	name := state.IfName(l.ID)
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("find %s: %w", name, err)
	}
	if err := netlink.LinkSetMTU(link, state.MTU); err != nil {
		return fmt.Errorf("set mtu on %s: %w", name, err)
	}
	// The effective rp_filter is max(all, <iface>), so clearing "all" is not
	// enough on its own.
	if err := sysctl("ipv4/conf/"+name+"/rp_filter", "0"); err != nil {
		return err
	}
	if err := addAddr(link, l.Transport); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring up %s: %w", name, err)
	}
	// A /31 gives both ends an on-link address, but make the peer route
	// explicit so per-fiber probing does not depend on prefix semantics on a
	// point-to-point TUN.
	peer := net.ParseIP(l.PeerTransport)
	if peer == nil {
		return fmt.Errorf("link %s: bad peer transport address %q", l.ID, l.PeerTransport)
	}
	route := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       &net.IPNet{IP: peer, Mask: net.CIDRMask(32, 32)},
		Scope:     netlink.SCOPE_LINK,
	}
	if err := netlink.RouteReplace(route); err != nil {
		return fmt.Errorf("add peer route %s on %s: %w", l.PeerTransport, name, err)
	}
	if l.LatencyMs > 0 {
		if err := setLatency(link, l.LatencyMs); err != nil {
			return err
		}
	}
	return nil
}

// ApplyRoutes installs the L2 forwarding table. Each route names a fiber; since
// a fiber is point-to-point with a single peer, the interface *is* the next hop.
//
// Every route pins its preferred source to the node's own overlay address. This
// is not cosmetic. Without it the kernel picks the source from the outgoing
// interface, which is that fiber's transport /31 -- an address no node further
// than one hop away has ever heard of. Directly connected pings still work,
// because the transport address is on-link at the far end, so the bug hides
// until the moment a packet has to cross a transit node, and then it dies in
// the kernel with nothing logged anywhere.
func ApplyRoutes(routes []state.Route, overlaySrc net.IP) error {
	if overlaySrc == nil {
		return fmt.Errorf("routes need an overlay source address")
	}
	for _, r := range routes {
		_, dst, err := net.ParseCIDR(r.Dst)
		if err != nil {
			return fmt.Errorf("route %q: %w", r.Dst, err)
		}
		name := state.IfName(r.Dev)
		link, err := netlink.LinkByName(name)
		if err != nil {
			return fmt.Errorf("route to %s via %s: %w", r.Dst, name, err)
		}
		route := &netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       dst,
			Src:       overlaySrc,
			Scope:     netlink.SCOPE_LINK,
		}
		if err := netlink.RouteReplace(route); err != nil {
			return fmt.Errorf("install route %s dev %s: %w", r.Dst, name, err)
		}
	}
	return nil
}

// SyncRoutes makes the kernel match the desired forwarding table exactly:
// installs what is missing and removes what is no longer wanted.
//
// Only routes pointing at a fiber are considered, so nothing the operator or the
// distribution put on the machine is ever touched. Converging in both directions
// is what makes the agent declarative -- otherwise a destination that moved to a
// different next hop would leave the old route behind and the two would race.
func SyncRoutes(routes []state.Route, overlaySrc net.IP) error {
	if err := ApplyRoutes(routes, overlaySrc); err != nil {
		return err
	}
	wanted := make(map[string]bool, len(routes))
	for _, r := range routes {
		wanted[r.Dst] = true
	}
	links, err := netlink.LinkList()
	if err != nil {
		return fmt.Errorf("list interfaces: %w", err)
	}
	for _, link := range links {
		name := link.Attrs().Name
		if !strings.HasPrefix(name, ifPrefix) {
			continue
		}
		existing, err := netlink.RouteList(link, netlink.FAMILY_V4)
		if err != nil {
			return fmt.Errorf("list routes on %s: %w", name, err)
		}
		for _, rt := range existing {
			if rt.Dst == nil || rt.Protocol == unix.RTPROT_KERNEL {
				continue // kernel's own on-link prefix for the transport /31
			}
			ones, bits := rt.Dst.Mask.Size()
			if ones != 32 || bits != 32 {
				continue // only the /32 overlay routes are ours to manage
			}
			if wanted[rt.Dst.String()] || isTransportPeer(rt) {
				continue
			}
			if err := netlink.RouteDel(&rt); err != nil {
				return fmt.Errorf("remove stale route %s: %w", rt.Dst, err)
			}
		}
	}
	return nil
}

// isTransportPeer reports whether a route is the link-scope entry to the far end
// of a fiber's /31, which SetupLink owns and SyncRoutes must not remove.
func isTransportPeer(rt netlink.Route) bool {
	return rt.Src == nil && rt.Gw == nil && rt.Dst != nil && transportPool.Contains(rt.Dst.IP)
}

// SetNextHop repoints a single destination at a different fiber. This is the
// whole of what a manual next-hop override does at runtime: one route replace,
// no WireGuard reconfiguration, so an in-flight tunnel cannot be disturbed.
func SetNextHop(dst, linkID string) error {
	src, err := OverlayAddr()
	if err != nil {
		return err
	}
	return ApplyRoutes([]state.Route{{Dst: dst, Dev: linkID}}, src)
}

// OverlayAddr reads the node's permanent overlay address off overlay0, so a
// short-lived process can adjust routes without being handed the whole state.
func OverlayAddr() (net.IP, error) {
	link, err := netlink.LinkByName(OverlayDevice)
	if err != nil {
		return nil, fmt.Errorf("find %s: %w", OverlayDevice, err)
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return nil, fmt.Errorf("list %s addresses: %w", OverlayDevice, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%s has no overlay address", OverlayDevice)
	}
	return addrs[0].IP, nil
}

func addAddr(link netlink.Link, cidr string) error {
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		return fmt.Errorf("parse address %q: %w", cidr, err)
	}
	if err := netlink.AddrReplace(link, addr); err != nil {
		return fmt.Errorf("assign %s to %s: %w", cidr, link.Attrs().Name, err)
	}
	return nil
}

// SetLatency attaches a netem qdisc to an interface by name. Only the testbed
// uses it; the controller has no notion of injected delay.
func SetLatency(ifname string, ms int) error {
	link, err := netlink.LinkByName(ifname)
	if err != nil {
		return fmt.Errorf("find %s: %w", ifname, err)
	}
	return setLatency(link, ms)
}

// setLatency attaches a netem qdisc. Delay is injected on the fiber itself
// rather than on the underlay, so each link's latency is independent even
// though every link shares one physical NIC in the testbed.
func setLatency(link netlink.Link, ms int) error {
	qdisc := netlink.NewNetem(
		netlink.QdiscAttrs{
			LinkIndex: link.Attrs().Index,
			Handle:    netlink.MakeHandle(1, 0),
			Parent:    netlink.HANDLE_ROOT,
		},
		netlink.NetemQdiscAttrs{
			Latency: uint32(ms) * 1000, // netem takes microseconds
			Limit:   10000,
		},
	)
	if err := netlink.QdiscReplace(qdisc); err != nil {
		return fmt.Errorf("set %dms latency on %s: %w", ms, link.Attrs().Name, err)
	}
	return nil
}
