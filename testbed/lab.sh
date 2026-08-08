#!/usr/bin/env bash
# M0 mechanism proof.
#
# Builds a four-node topology inside unprivileged user+network namespaces and
# asserts that the two-layer design actually forwards packets. No root, no
# kernel WireGuard module, no containers -- so this runs on a laptop and can be
# re-run after every change, which is the entire point.
#
#        l1(10ms)      l2(10ms)      l3(10ms)
#   A ------------ B ------------ C ------------ D
#   |                                            |
#   +---------------- l4 (120ms) ----------------+
#
# The three-hop chain is cheaper than the direct fiber, so "it forwarded" and
# "it took the shortcut" can never be confused for one another.
#
# usage: testbed/lab.sh
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NETLAB="$REPO/bin/netlab"
LAB="${LAB_DIR:-/tmp/sdwan-lab}"
NODES=(A B C D)
declare -A UNDERLAY=([A]=10 [B]=20 [C]=30 [D]=40)
declare -A OVERLAY=([A]=10.88.0.1 [B]=10.88.0.2 [C]=10.88.0.3 [D]=10.88.0.4)

# Re-exec into a user+net+mount+pid namespace. Inside it we are uid 0 with
# CAP_NET_ADMIN over our own namespaces, which is enough for veth, bridges,
# dummy interfaces, netem and TUN -- all without touching the real host.
#
# The PID namespace is not optional. `ip netns exec` forks, so killing the pid
# bash recorded leaves the real node process alive; orphaned nodes then keep
# running in a torn-down netns, spraying "network is unreachable" into the same
# log files the next run reads. As PID 1 of a pid namespace this script cannot
# leak: the kernel reaps everything the moment it exits.
if [[ "${IN_LAB_NS:-}" != "1" ]]; then
    [[ -x "$NETLAB" ]] || { echo "build first: go build -o bin/netlab ./cmd/netlab"; exit 1; }
    exec unshare -Urnm --pid --fork --mount-proc --propagation private \
        env IN_LAB_NS=1 LAB_DIR="$LAB" "$0" "$@"
fi

PASS=0; FAIL=0
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$1"; PASS=$((PASS+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; printf '       %s\n' "${2:-}"; FAIL=$((FAIL+1)); }
step() { printf '\n\033[1m%s\033[0m\n' "$1"; }
nx()   { ip netns exec "$1" "${@:2}"; }

# ---------------------------------------------------------------- underlay

step "underlay: bridge + 4 namespaces on 100.0.0.0/24"
mount -t tmpfs none /run 2>/dev/null
mkdir -p /run/netns "$LAB"
ip link add br0 type bridge && ip link set br0 up
for n in "${NODES[@]}"; do
    ip netns add "$n"
    ip link add "v-$n" type veth peer name "e-$n"
    ip link set "v-$n" master br0 && ip link set "v-$n" up
    ip link set "e-$n" netns "$n"
    nx "$n" ip link set lo up
    nx "$n" ip link set "e-$n" name eth0
    nx "$n" ip addr add "100.0.0.${UNDERLAY[$n]}/24" dev eth0
    nx "$n" ip link set eth0 up
done
nx A ping -c1 -W2 100.0.0.40 >/dev/null 2>&1 \
    && ok "underlay reachable (A -> D on the flat segment)" \
    || bad "underlay unreachable" "veth/bridge setup failed"

# ---------------------------------------------------------------- fibers

step "topology: generating keys and desired state"
"$NETLAB" gen "$LAB/state" | sed 's/^/  /'

step "starting nodes"
declare -A PID
for n in "${NODES[@]}"; do
    nx "$n" "$NETLAB" run "$LAB/state/$n.json" >"$LAB/$n.log" 2>&1 &
    PID[$n]=$!
done
cleanup() {
    for n in "${NODES[@]}"; do kill "${PID[$n]}" 2>/dev/null; done
    wait 2>/dev/null
}
trap cleanup EXIT
sleep 2
for n in "${NODES[@]}"; do
    grep -q " up: overlay=" "$LAB/$n.log" \
        && ok "$n started $(grep -o 'fibers=[0-9]* routes=[0-9]*' "$LAB/$n.log")" \
        || bad "$n failed to start" "$(tail -3 "$LAB/$n.log")"
done

# Force the first handshake on every fiber by probing its transport /31. This
# is also exactly how the agent will measure per-link RTT in production.
step "L1: each fiber independently reachable (ping the peer's transport /31)"
probe() { # node, peer-transport, label
    # Discard the first exchange: it pays for the WireGuard handshake and can be
    # a second or more. The agent's RTT probe has to do the same, or the very
    # first sample after a link comes up poisons the routing metric.
    nx "$1" ping -c2 -W5 -i0.3 "$2" >/dev/null 2>&1
    local out; out=$(nx "$1" ping -c3 -W3 -i0.3 "$2" 2>&1)
    local rtt; rtt=$(sed -n 's/.*= [0-9.]*\/\([0-9.]*\)\/.*/\1/p' <<<"$out")
    if [[ -n "$rtt" ]]; then ok "$3  rtt=${rtt}ms"; else bad "$3 unreachable" "$(tail -2 <<<"$out")"; fi
}
probe A 100.64.0.1 "l1  A->B"
probe B 100.64.0.3 "l2  B->C"
probe C 100.64.0.5 "l3  C->D"
probe A 100.64.0.7 "l4  A->D (slow direct)"

# ---------------------------------------------------------------- L2 routing

# ttl tells us how many nodes forwarded the reply; rtt tells us which fibers it
# crossed. Together they pin down the actual path, not just "it worked".
overlay_ping() { # node, dst -> "ttl rtt"
    local out; out=$(nx "$1" ping -c5 -W3 -i0.3 "$2" 2>&1)
    local ttl rtt
    ttl=$(grep -o 'ttl=[0-9]*' <<<"$out" | head -1 | cut -d= -f2)
    rtt=$(sed -n 's/.*= [0-9.]*\/\([0-9.]*\)\/.*/\1/p' <<<"$out")
    [[ -n "$ttl" && -n "$rtt" ]] && echo "$ttl $rtt" || echo ""
}
expect() { # label, node, dst, want_ttl, lo, hi
    local r; r=$(overlay_ping "$2" "$3")
    if [[ -z "$r" ]]; then bad "$1" "no reply from $3"; return; fi
    read -r ttl rtt <<<"$r"
    local within; within=$(awk -v r="$rtt" -v lo="$5" -v hi="$6" 'BEGIN{print (r>=lo && r<=hi)?1:0}')
    if [[ "$ttl" == "$4" && "$within" == "1" ]]; then
        ok "$1  ttl=$ttl rtt=${rtt}ms"
    else
        bad "$1" "got ttl=$ttl rtt=${rtt}ms, want ttl=$4 rtt in [$5,$6]ms"
    fi
}

# The reply's ttl counts transit nodes on the *return* path, not fibers:
# 64 minus one decrement per forwarding node. A<->D over the chain has two
# transit nodes (B and C), so the reply lands with ttl 62.
step "L2: multi-hop forwarding over the cheap 3-hop chain"
expect "A -> D  via B,C      " A 10.88.0.4 62 20 55
expect "D -> A  via C,B      " D 10.88.0.1 62 20 55
expect "B -> D  via C        " B 10.88.0.4 63 12 40

step "L2: asymmetric paths (A->D direct, D->A still via the chain)"
# This is the case the single-wg0 design cannot express at all: there, AllowedIPs
# doubles as the inbound source filter, so a reply arriving on a different fiber
# than the one the destination routes out of is dropped.
nx A "$NETLAB" nexthop 10.88.0.4/32 l4 | sed 's/^/  A: /'
# ttl cannot tell these two apart (the return path is the chain either way);
# the round-trip time is the discriminator: ~60ms out on l4 plus ~15ms back
# along the three cheap fibers.
expect "A -> D  out l4, back the chain" A 10.88.0.4 62 55 105

step "L2: symmetric direct, both ends on the slow fiber"
nx D "$NETLAB" nexthop 10.88.0.1/32 l4 | sed 's/^/  D: /'
expect "A -> D  direct both ways" A 10.88.0.4 64 100 145

step "L2: repoint back to the chain"
nx A "$NETLAB" nexthop 10.88.0.4/32 l1 | sed 's/^/  A: /'
nx D "$NETLAB" nexthop 10.88.0.1/32 l3 | sed 's/^/  D: /'
expect "A -> D  back on the chain" A 10.88.0.4 62 20 55

# ---------------------------------------------------------------- payload

step "MTU: bulk transfer across 3 hops (a PMTU black hole stalls here)"
nx D "$NETLAB" serve 10.88.0.4:9000 >"$LAB/sink.log" 2>&1 &
SINK=$!
sleep 0.5
out=$(nx A timeout 60 "$NETLAB" bench 10.88.0.4:9000 20 2>&1)
kill $SINK 2>/dev/null
if grep -q "Mbit/s" <<<"$out"; then ok "20MB A->D  $(grep -o '([0-9.]* Mbit/s)' <<<"$out")"
else bad "bulk transfer stalled or failed" "$out"; fi

# ---------------------------------------------------------------- failure

step "failure: node B dies, chain breaks, reroute onto the direct fiber"
# Kill by config path, not by the recorded pid: `ip netns exec` forks, so the
# pid bash captured is the wrapper, not the node.
pkill -f "state/B.json"; sleep 1.5
if [[ -z "$(overlay_ping A 10.88.0.4)" ]]; then ok "A -> D down while routed through dead B"
else bad "A -> D still up" "expected the chain to be broken"; fi
nx A "$NETLAB" nexthop 10.88.0.4/32 l4 | sed 's/^/  A: /'
nx D "$NETLAB" nexthop 10.88.0.1/32 l4 | sed 's/^/  D: /'
expect "A -> D  recovered on l4" A 10.88.0.4 64 100 145

# ----------------------------------------------------------------

printf '\n\033[1m%d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
