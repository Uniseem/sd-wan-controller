package controlserver

// installScript is what the console's join command pipes into a shell. It is
// served by the controller rather than fetched from a code host, so a new node
// only ever needs to reach the controller -- and the controller is by definition
// something it must be able to reach anyway.
//
// Note the deliberate absence of any parent-node relaying: every node installs
// from the controller directly. Chaining installs through a parent, as an
// earlier attempt did, makes one broken node take out everything beneath it and
// leaves no way to bisect the failure.
const installScript = `#!/usr/bin/env bash
set -euo pipefail

CONTROLLER=""; FINGERPRINT=""; TOKEN=""; NAME="$(hostname -s 2>/dev/null || echo node)"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --controller)  CONTROLLER="$2"; shift 2 ;;
    --fingerprint) FINGERPRINT="$2"; shift 2 ;;
    --token)       TOKEN="$2"; shift 2 ;;
    --name)        NAME="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$CONTROLLER" && -n "$FINGERPRINT" && -n "$TOKEN" ]] || {
  echo "usage: install-agent.sh --controller URL --fingerprint HEX --token TOKEN [--name NAME]" >&2
  exit 2
}
[[ "$(id -u)" == "0" ]] || { echo "run as root" >&2; exit 1; }

case "$(uname -m)" in
  x86_64)  ARCH=amd64 ;;
  aarch64) ARCH=arm64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

DATA=/var/lib/sdwan-agent
install -d -m 0700 "$DATA"

echo "==> downloading agent"
# The controller's certificate is self-signed and pinned by fingerprint, not by
# a certificate authority, so curl is told not to apply its own chain checks;
# the agent verifies the pin itself on every connection afterwards.
curl -fsSLk "$CONTROLLER/download/sdwan-agent?arch=$ARCH" -o /usr/local/bin/sdwan-agent.new
chmod 0755 /usr/local/bin/sdwan-agent.new
mv /usr/local/bin/sdwan-agent.new /usr/local/bin/sdwan-agent

echo "==> registering with the controller"
/usr/local/bin/sdwan-agent join \
  --controller "$CONTROLLER" --fingerprint "$FINGERPRINT" --token "$TOKEN" --name "$NAME"

echo "==> installing service"
cat >/etc/systemd/system/sdwan-agent.service <<'UNIT'
[Unit]
Description=sd-wan agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/sdwan-agent run
Restart=always
RestartSec=3
# The agent creates WireGuard interfaces and edits the routing table.
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
StateDirectory=sdwan-agent

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now sdwan-agent.service
sleep 2
systemctl --no-pager --lines=5 status sdwan-agent.service || true

echo
echo "$NAME is enrolled. Open the console to give it a fiber to a node it can reach."
`

// UninstallScript removes an agent. Kept next to the installer so the two stay
// in step about paths.
const UninstallScript = `#!/usr/bin/env bash
set -euo pipefail
[[ "$(id -u)" == "0" ]] || { echo "run as root" >&2; exit 1; }
systemctl disable --now sdwan-agent.service 2>/dev/null || true
rm -f /etc/systemd/system/sdwan-agent.service
systemctl daemon-reload 2>/dev/null || true
rm -f /usr/local/bin/sdwan-agent
if [[ "${1:-}" == "--purge" ]]; then rm -rf /var/lib/sdwan-agent; fi
echo "agent removed"
`
