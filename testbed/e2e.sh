#!/usr/bin/env bash
# End-to-end test of the real system: the actual controller binary, the actual
# agent binary, either HTTP control plane or optional HTTPS certificate pinning, and the
# real routing compiler -- all inside unprivileged namespaces on one laptop.
#
#   ctl 100.0.0.1        controller (console + API + compiler + database)
#   A   100.0.0.10 ─┐
#   B   100.0.0.20 ─┼─ flat "internet" segment, 100.0.0.0/24
#   C   100.0.0.30 ─┤
#   D   100.0.0.40 ─┘
#   nat 100.0.0.50 ── 192.168.9.1   real masquerading gateway (nftables via netlink)
#   E                 192.168.9.10  behind NAT: no inbound reachability at all
#
# Fibers are created through the console API exactly as a person would, and the
# assertions check what actually reaches the wire: which path a packet took, how
# long it took, and how many nodes forwarded it.
#
# usage: testbed/e2e.sh
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CTLBIN="$REPO/bin/sdwan-control"
AGENT="$REPO/bin/sdwan-agent"
NETLAB="$REPO/bin/netlab"
LAB="${LAB_DIR:-/tmp/sdwan-e2e}"
ADMIN_PW="testbed-password-1"
CONTROL_SCHEME="${CONTROL_SCHEME:-https}"
case "$CONTROL_SCHEME" in
    https) CONTROL_PORT=8443 ;;
    http)  CONTROL_PORT=14301 ;;
    *) echo "CONTROL_SCHEME must be http or https" >&2; exit 2 ;;
esac
CTL_URL="$CONTROL_SCHEME://100.0.0.1:$CONTROL_PORT"
NODES=(A B C D)
declare -A UNDERLAY=([A]=10 [B]=20 [C]=30 [D]=40)

if [[ "${IN_LAB_NS:-}" != "1" ]]; then
    for b in "$CTLBIN" "$AGENT" "$NETLAB"; do
        [[ -x "$b" ]] || { echo "missing $b -- run: go build -o bin/... ./cmd/..."; exit 1; }
    done
    rm -rf "$LAB"
    exec unshare -Urnm --pid --fork --mount-proc --propagation private \
        env IN_LAB_NS=1 LAB_DIR="$LAB" CONTROL_SCHEME="$CONTROL_SCHEME" "$0" "$@"
fi

PASS=0; FAIL=0
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$1"; PASS=$((PASS+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; [[ -n "${2:-}" ]] && printf '       %s\n' "$2"; FAIL=$((FAIL+1)); }
step() { printf '\n\033[1m%s\033[0m\n' "$1"; }
nx()   { ip netns exec "$1" "${@:2}"; }

overlay_ping() { # node dst -> "ttl rtt"
    local out; out=$(nx "$1" ping -c5 -W3 -i0.3 "$2" 2>&1)
    local ttl rtt
    ttl=$(grep -o 'ttl=[0-9]*' <<<"$out" | head -1 | cut -d= -f2)
    rtt=$(sed -n 's/.*= [0-9.]*\/\([0-9.]*\)\/.*/\1/p' <<<"$out")
    [[ -n "$ttl" && -n "$rtt" ]] && echo "$ttl $rtt" || echo ""
}
# Overlay addresses are allocated by the controller, not chosen here, so they
# are read back by name. Assuming a numbering the test does not own is how you
# end up pinging a node that never existed.
declare -A OVL
load_addrs() {
    while read -r name ip; do [[ -n "$name" ]] && OVL[$name]="$ip"; done < <(
        api GET /api/admin/state | python3 -c '
import sys,json
for n in json.load(sys.stdin).get("nodes") or []:
    print(n["name"], n["overlay"].split("/")[0])')
}
addr() { echo "${OVL[$1]:?overlay address for $1 is not known yet}"; }

# The console API, driven exactly as the browser drives it.
api() { # method path [json]
    local m="$1" p="$2" b="${3:-}"
    if [[ -n "$b" ]]; then
        nx ctl wget -q -O - --content-on-error --no-check-certificate --method="$m" \
            --header='Content-Type: application/json' \
            --header="Authorization: Bearer $ADMIN_PW" --body-data="$b" "$CTL_URL$p"
    else
        nx ctl wget -q -O - --content-on-error --no-check-certificate --method="$m" \
            --header="Authorization: Bearer $ADMIN_PW" "$CTL_URL$p"
    fi
}
jget() { python3 -c 'import sys,json;d=json.load(sys.stdin);print(eval("d"+sys.argv[1]))' "$1" 2>/dev/null; }

# Convergence is not instantaneous and must not be asserted with a fixed sleep:
# an agent reports every 5s and the controller recompiles every 5s, so a change
# can legitimately take ~20s to reach the far side of the network. Polling to a
# deadline makes the test assert "this becomes true" instead of "this is true at
# the moment I happened to look", which is the difference between a suite that
# catches regressions and one that is ignored for flaking.
DEADLINE=75
until_ok() { # description, predicate...
    local desc="$1"; shift
    local end=$((SECONDS + DEADLINE))
    while (( SECONDS < end )); do
        if "$@"; then ok "$desc ($((SECONDS - end + DEADLINE))s)"; return 0; fi
        sleep 2
    done
    bad "$desc" "still not true after ${DEADLINE}s"
    return 1
}
links_up() { [[ "$(api GET /api/admin/state | python3 -c '
import sys,json; d=json.load(sys.stdin)
print(sum(1 for l in d.get("links") or [] if l["up"]))' 2>/dev/null)" == "$1" ]]; }
reaches()  { [[ -n "$(overlay_ping "$1" "$(addr "$2")")" ]]; }
unreachable() { [[ -z "$(overlay_ping "$1" "$(addr "$2")")" ]]; }
ttl_is()   { local r; r=$(overlay_ping "$1" "$(addr "$2")"); [[ -n "$r" && "${r%% *}" == "$3" ]]; }
slower_than() { local r; r=$(overlay_ping "$1" "$(addr "$2")")
    [[ -n "$r" ]] && awk -v v="${r##* }" -v t="$3" 'BEGIN{exit !(v>t)}'; }

# ---------------------------------------------------------------- underlay

step "underlay: controller plus four nodes on a flat segment"
mount -t tmpfs none /run 2>/dev/null
mkdir -p /run/netns "$LAB"
ip link add br0 type bridge && ip link set br0 up
for n in ctl "${NODES[@]}"; do
    ip netns add "$n"
    ip link add "v-$n" type veth peer name "e-$n"
    ip link set "v-$n" master br0 && ip link set "v-$n" up
    ip link set "e-$n" netns "$n"
    nx "$n" ip link set lo up
    nx "$n" ip link set "e-$n" name eth0
    nx "$n" ip link set eth0 up
done
nx ctl ip addr add 100.0.0.1/24 dev eth0
for n in "${NODES[@]}"; do nx "$n" ip addr add "100.0.0.${UNDERLAY[$n]}/24" dev eth0; done
nx A ping -c1 -W2 100.0.0.1 >/dev/null 2>&1 \
    && ok "nodes can reach the controller's address" \
    || bad "underlay broken"

# ---------------------------------------------------------------- controller

step "controller: init and start"
mkdir -p "$LAB/ctl"
init_out=$(nx ctl "$CTLBIN" init --data-dir "$LAB/ctl" --listen ":$CONTROL_PORT" --public-url "$CTL_URL" --password "$ADMIN_PW" 2>&1)
FP=$(grep -o 'fingerprint  [0-9a-f]*' <<<"$init_out" | awk '{print $2}')
if [[ "$CONTROL_SCHEME" == https ]]; then
    [[ -n "$FP" ]] && ok "initialised, certificate fingerprint ${FP:0:16}…" || bad "init failed" "$init_out"
else
    [[ -z "$FP" && ! -e "$LAB/ctl/controller.crt" ]] && ok "initialised in HTTP mode without a certificate" || bad "HTTP init unexpectedly created TLS state" "$init_out"
fi

nx ctl "$CTLBIN" run --data-dir "$LAB/ctl" --listen ":$CONTROL_PORT" >"$LAB/ctl.log" 2>&1 &
for i in $(seq 30); do
    nx ctl wget -q -O /dev/null --no-check-certificate "$CTL_URL/healthz" 2>/dev/null && break
    sleep 0.3
done
nx ctl wget -q -O - --no-check-certificate "$CTL_URL/healthz" 2>/dev/null | grep -q ok \
    && ok "control plane is serving ${CONTROL_SCHEME^^}" || bad "controller did not come up" "$(tail -5 "$LAB/ctl.log")"

# ---------------------------------------------------------------- enrolment

step "enrolment: each node joins with a one-time token"
for n in "${NODES[@]}"; do
    tok=$(api POST /api/admin/join-token '{"listen_ports":"51820-51999"}' | jget "['token']")
    if [[ -z "$tok" ]]; then bad "$n: could not mint a join token"; continue; fi
    out=$(nx "$n" "$AGENT" join --dir "$LAB/$n" --controller "$CTL_URL" \
            --fingerprint "$FP" --token "$tok" --listen-ports 51820-51999 --name "$n" 2>&1)
    if grep -q "joined as" <<<"$out"; then
        ok "$n joined as $(grep -o 'overlay address [0-9./]*' <<<"$out" | awk '{print $3}')"
    else
        bad "$n failed to join" "$out"
    fi
done

step "enrolment: a used token cannot be replayed"
tok=$(api POST /api/admin/join-token '{"listen_ports":"51820-51999"}' | jget "['token']")
nx A "$AGENT" join --dir "$LAB/replay1" --controller "$CTL_URL" --fingerprint "$FP" --token "$tok" --listen-ports 51820-51999 --name replay1 >/dev/null 2>&1
if nx A "$AGENT" join --dir "$LAB/replay2" --controller "$CTL_URL" --fingerprint "$FP" --token "$tok" --listen-ports 51820-51999 --name replay2 >/dev/null 2>&1
then bad "the same join token worked twice"
else ok "a second use of the same token is refused"; fi

if [[ "$CONTROL_SCHEME" == https ]]; then
    step "enrolment: a wrong certificate fingerprint is refused"
    tok=$(api POST /api/admin/join-token '{"listen_ports":"51820-51999"}' | jget "['token']")
    if nx A "$AGENT" join --dir "$LAB/badfp" --controller "$CTL_URL" \
          --fingerprint "0000000000000000000000000000000000000000000000000000000000000000" \
          --token "$tok" --listen-ports 51820-51999 --name badfp >/dev/null 2>&1
    then bad "the agent accepted an unpinned controller"
    else ok "pinning rejects a controller with the wrong certificate"; fi
else
    step "enrolment: HTTP mode has no certificate pin"
    ok "HTTP join deliberately needs no certificate fingerprint"
fi

step "agents: start"
for n in "${NODES[@]}"; do
    nx "$n" "$AGENT" run --dir "$LAB/$n" >"$LAB/$n.log" 2>&1 &
done
sleep 3
for n in "${NODES[@]}"; do
    grep -qE "applied config|sync" "$LAB/$n.log" && ok "$n agent is talking to the controller" \
        || bad "$n agent is not syncing" "$(tail -3 "$LAB/$n.log")"
done

# ---------------------------------------------------------------- fibers

# Attach nodes one at a time, each to a node already in the network -- the
# "mount a leaf" shape. Only the listener's address has to be reachable.
step "fibers: attach nodes one at a time, as the console would"
node_id() { api GET /api/admin/state | python3 -c '
import sys,json
d=json.load(sys.stdin)
print(next((n["id"] for n in d.get("nodes") or [] if n["name"]==sys.argv[1]), ""))' "$1"; }
replay_id=$(node_id replay1)
[[ -n "$replay_id" ]] && api DELETE "/api/admin/nodes/$replay_id" >/dev/null
for n in "${NODES[@]}"; do declare "ID_$n=$(node_id "$n")"; done
declare -A ID=([A]="$ID_A" [B]="$ID_B" [C]="$ID_C" [D]="$ID_D")
load_addrs

# Sets LINK_ID rather than echoing it: the PASS/FAIL lines also go to stdout, so
# capturing this function's output would swallow them into the variable.
LINK_ID=""
mklink() { # initiator listener listener-underlay-ip
    local out; out=$(api POST /api/admin/links \
        "{\"initiator\":\"${ID[$1]}\",\"listener\":\"${ID[$2]}\",\"endpoint\":\"$3\"}")
    LINK_ID=$(jget "['id']" <<<"$out")
    if [[ -n "$LINK_ID" ]]; then ok "fiber $1 -> $2 created ($LINK_ID)"
    else bad "could not create fiber $1 -> $2" "$out"; fi
}
mklink A B 100.0.0.20; L1=$LINK_ID
mklink B C 100.0.0.30; L2=$LINK_ID
mklink C D 100.0.0.40; L3=$LINK_ID

step "fibers: come up and get measured"
until_ok "all 3 fibers report a live handshake" links_up 3

# ---------------------------------------------------------------- reachability

step "any node reaches any other node, without a fiber between them"
until_ok "routing has converged across the whole network" reaches A D
for from in "${NODES[@]}"; do
    for to in "${NODES[@]}"; do
        [[ "$from" == "$to" ]] && continue
        r=$(overlay_ping "$from" "$(addr "$to")")
        if [[ -n "$r" ]]; then read -r ttl rtt <<<"$r"; ok "$from -> $to  ttl=$ttl rtt=${rtt}ms"
        else bad "$from -> $to unreachable"; fi
    done
done

# ---------------------------------------------------------------- path choice

step "a new fiber appears and the cheaper path is adopted automatically"
# Make the chain expensive, then give A and D a direct fiber. Routing should
# move A<->D onto it because it is measurably better, not because it is newer.
for n in A B C D; do
    for i in $(nx "$n" ls /sys/class/net | grep '^wg-'); do
        nx "$n" "$NETLAB" netem "$i" 25 >/dev/null 2>&1
    done
done
until_ok "the chain is now measurably slow" slower_than A D 100
before=$(overlay_ping A "$(addr D)")
mklink A D 100.0.0.40; L4=$LINK_ID
if until_ok "A<->D moved onto the new direct fiber (was ${before})" ttl_is A D 64; then
    printf '       now %s\n' "$(overlay_ping A "$(addr D)")"
fi

step "a manual next hop overrides the automatic choice"
# Overriding a whole path is one atomic edit. Applied hop by hop it could not be
# entered at all: after pinning only A's first hop, B -- still routing itself --
# would send the traffic straight back to A over the fast direct fiber, and the
# controller would rightly refuse the loop.
pins() { api POST /api/admin/pins "{\"pins\":[$1]}"; }
p() { printf '{"node_id":"%s","dst_id":"%s","link_id":"%s"}' "$1" "$2" "$3"; }
out=$(pins "$(p "${ID[A]}" "${ID[D]}" "$L1"),$(p "${ID[B]}" "${ID[D]}" "$L2"),$(p "${ID[D]}" "${ID[A]}" "$L3"),$(p "${ID[C]}" "${ID[A]}" "$L2")")
if ! grep -q '"ok"' <<<"$out"; then bad "the console refused the path override" "$out"; fi
if until_ok "pinned onto the slow chain, two nodes forwarding" ttl_is A D 62; then
    printf '       now %s (was ~0.7ms on the direct fiber)\n' "$(overlay_ping A "$(addr D)")"
fi

step "a pin that would create a forwarding loop is refused"
# A already sends D-bound traffic to B; sending B's D-bound traffic back to A
# closes the loop.
out=$(pins "$(p "${ID[B]}" "${ID[D]}" "$L1")")
if grep -qi 'loop' <<<"$out"; then ok "refused: $(jget "['error']" <<<"$out" | head -c 100)"
else bad "a looping pin was accepted" "$out"; fi

step "the network still works after the rejected pin"
until_ok "A -> D still on the pinned chain, so nothing was changed" ttl_is A D 62

step "clearing the pins returns to automatic routing"
out=$(pins "$(p "${ID[A]}" "${ID[D]}" ""),$(p "${ID[B]}" "${ID[D]}" ""),$(p "${ID[D]}" "${ID[A]}" ""),$(p "${ID[C]}" "${ID[A]}" "")")
grep -q '"ok"' <<<"$out" || bad "could not clear the overrides" "$out"
until_ok "back on the direct fiber automatically" ttl_is A D 64

# ---------------------------------------------------------------- nat

step "NAT: a node with no inbound reachability at all"
# A real masquerading gateway, not a simulation of one: the rules go in through
# netlink because these namespaces have no iptables or nft binary. This is the
# one property that cannot be argued from the design alone -- whether a node
# whose address nobody outside can route to still works as a full member.
ip link add br1 type bridge && ip link set br1 up
for n in nat E; do
    ip netns add "$n"
    nx "$n" ip link set lo up
done
ip link add v-nat0 type veth peer name e-nat0; ip link set v-nat0 master br0 up; ip link set e-nat0 netns nat
ip link add v-nat1 type veth peer name e-nat1; ip link set v-nat1 master br1 up; ip link set e-nat1 netns nat
ip link add v-E type veth peer name e-E;       ip link set v-E    master br1 up; ip link set e-E    netns E
nx nat ip addr add 100.0.0.50/24 dev e-nat0;   nx nat ip link set e-nat0 up
nx nat ip addr add 192.168.9.1/24 dev e-nat1;  nx nat ip link set e-nat1 up
nx nat sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
nx nat "$NETLAB" nat e-nat0 >/dev/null && ok "masquerading gateway is up" || bad "could not install NAT"
nx E ip addr add 192.168.9.10/24 dev e-E; nx E ip link set e-E up
nx E ip route add default via 192.168.9.1

nx E ping -c1 -W2 100.0.0.1 >/dev/null 2>&1 \
    && ok "E can reach the controller through NAT" || bad "E cannot reach the controller"
if nx A ping -c1 -W2 192.168.9.10 >/dev/null 2>&1; then
    bad "A can reach E directly -- this is not really NAT"
else
    ok "nothing outside can reach E directly (that is the point)"
fi

step "NAT: E joins and is given a fiber, as the initiator"
tok=$(api POST /api/admin/join-token '{"listen_ports":"51820-51999"}' | jget "['token']")
out=$(nx E "$AGENT" join --dir "$LAB/E" --controller "$CTL_URL" --fingerprint "$FP" --token "$tok" --listen-ports 51820-51999 --name E 2>&1)
grep -q "joined as" <<<"$out" && ok "E joined from behind NAT" || bad "E failed to join" "$out"
nx E "$AGENT" run --dir "$LAB/E" >"$LAB/E.log" 2>&1 &
sleep 3
ID[E]=$(node_id E)
load_addrs
# E dials B. The reverse would be impossible, which is checked below.
mklink E B 100.0.0.20; L5=$LINK_ID
until_ok "the fiber to E comes up" links_up 5

step "NAT: the listener learned E's translated address"
seen=$(api GET /api/admin/state | python3 -c '
import sys,json
d=json.load(sys.stdin)
print(next((l.get("observed_endpoint","") for l in d["links"] if l["id"]==sys.argv[1]), ""))' "$L5")
if [[ "$seen" == 100.0.0.50:* ]]; then
    ok "B sees E at $seen -- the gateway's address, learned by roaming"
elif [[ "$seen" == 192.168.9.* ]]; then
    bad "B sees E at its untranslated private address ($seen)"
else
    bad "B has not observed an endpoint for E" "got '$seen'"
fi

step "NAT: E is a full member of the overlay"
# A fiber reporting itself up only means the tunnel handshook. The routes that
# make the rest of the network aware of E still have to be compiled and
# delivered, so this waits for that rather than asserting on the first attempt.
until_ok "routes to E have propagated" reaches E B
for peer in B A D; do
    r=$(overlay_ping E "$(addr "$peer")")
    if [[ -n "$r" ]]; then ok "E -> $peer  ttl/rtt: $r"; else bad "E -> $peer unreachable"; fi
done
until_ok "A -> E works too, through B, with no inbound path to E" reaches A E

step "NAT: a fiber pointed the wrong way never comes up"
# D would have to dial E, and E has no address anything outside can route to.
# This is why the initiator/listener choice is frozen at creation: there is no
# safe way to swap it once traffic depends on it.
mklink D E 192.168.9.10; L6=$LINK_ID
sleep 25
wrong_up=$(api GET /api/admin/state | python3 -c '
import sys,json
d=json.load(sys.stdin)
print(next((l["up"] for l in d["links"] if l["id"]==sys.argv[1]), None))' "$L6")
[[ "$wrong_up" == "False" ]] && ok "D -> E stays down, as it must" \
    || bad "a fiber dialling an unreachable address reported itself up" "up=$wrong_up"
api DELETE "/api/admin/links/$L6" >/dev/null
until_ok "removing it leaves the network healthy" reaches E A

step "bulk transfer across the overlay"
nx D "$NETLAB" serve "$(addr D):9000" >"$LAB/sink.log" 2>&1 &
sleep 0.5
out=$(nx A timeout 90 "$NETLAB" bench "$(addr D):9000" 20 2>&1)
grep -q 'Mbit/s' <<<"$out" && ok "20MB A->D $(grep -o '([0-9.]* Mbit/s)' <<<"$out")" \
    || bad "bulk transfer failed" "$out"

# ---------------------------------------------------------------- failure

step "a node dies and the rest of the network reroutes around it"
pkill -f "run --dir $LAB/C"
until_ok "A -> B unaffected by C's death" reaches A B
until_ok "A -> D still reachable over the direct fiber" reaches A D
until_ok "C itself is now unreachable" unreachable A C

step "removing a fiber from the console"
out=$(api DELETE "/api/admin/links/$L4")
grep -q '"ok"' <<<"$out" || bad "the console refused to delete the fiber" "$out"
if ! until_ok "A -> D goes down: its only remaining path ran through the dead node" unreachable A D; then
    printf '\n       --- diagnosis ---\n'
    printf '       controller links: %s\n' "$(api GET /api/admin/state | python3 -c '
import sys,json
d=json.load(sys.stdin)
print([(l["id"][:6], l["up"], round(l["rtt_ms"],1)) for l in d.get("links") or []])')"
    printf '       controller A route to D: %s\n' "$(api GET /api/admin/state | python3 -c '
import sys,json
d=json.load(sys.stdin)
a=next(n["id"] for n in d["nodes"] if n["name"]=="A")
dd=next(n["id"] for n in d["nodes"] if n["name"]=="D")
print(d.get("next_hop",{}).get(a,{}).get(dd), "version", d["version"])')"
    printf '       A interfaces: %s\n' "$(nx A ls /sys/class/net | tr "\n" " ")"
    printf '       A overlay routes:\n'; nx A ip route | grep '10\.88\.' | sed 's/^/         /'
    printf '       A agent log tail:\n'; tail -4 "$LAB/A.log" | sed 's/^/         /'
fi

# ----------------------------------------------------------------

printf '\n\033[1m%d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
