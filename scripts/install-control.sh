#!/usr/bin/env bash
# Install the controller on a machine that agents can reach.
#
#   sudo bash install-control.sh --public-url https://YOUR_IP:8443
#
# The password is prompted for unless SDWAN_ADMIN_PASSWORD is set, so it never
# appears in the process table or the shell history.
set -euo pipefail

PUBLIC_URL=""; LISTEN=":8443"; SRC_DIR=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --public-url) PUBLIC_URL="$2"; shift 2 ;;
    --listen)     LISTEN="$2"; shift 2 ;;
    --from)       SRC_DIR="$2"; shift 2 ;;   # directory holding the built binaries
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ "$(id -u)" == "0" ]] || { echo "run as root" >&2; exit 1; }
if [[ -z "$PUBLIC_URL" ]]; then
  echo "--public-url is required." >&2
  echo "It must be the https address agents will actually dial, e.g. https://198.51.100.7:8443," >&2
  echo "and it goes into the certificate agents pin. Do not point it at a reverse proxy:" >&2
  echo "anything that terminates TLS replaces the certificate and every agent will refuse it." >&2
  exit 2
fi
[[ "$PUBLIC_URL" == https://* ]] || { echo "--public-url must start with https://" >&2; exit 2; }

SRC_DIR="${SRC_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../bin" 2>/dev/null && pwd || true)}"
for b in sdwan-control sdwan-agent; do
  [[ -x "$SRC_DIR/$b" ]] || { echo "missing $SRC_DIR/$b -- build first: make build" >&2; exit 1; }
done

echo "==> installing binaries"
install -m 0755 "$SRC_DIR/sdwan-control" /usr/local/bin/sdwan-control
# The agent binary is served to new nodes by the controller itself, so a node
# never needs to reach anything except the controller.
install -m 0755 "$SRC_DIR/sdwan-agent" /usr/local/bin/sdwan-agent
install -d -m 0700 /var/lib/sdwan-control

PW="${SDWAN_ADMIN_PASSWORD:-}"
if [[ -z "$PW" ]]; then
  read -rsp "admin password: " PW; echo
  read -rsp "again: " PW2; echo
  [[ "$PW" == "$PW2" ]] || { echo "passwords do not match" >&2; exit 1; }
fi

echo "==> initialising"
printf '%s\n' "$PW" | sdwan-control init \
  --data-dir /var/lib/sdwan-control --public-url "$PUBLIC_URL" --listen "$LISTEN"
unset PW PW2

echo "==> installing service"
cat >/etc/systemd/system/sdwan-control.service <<UNIT
[Unit]
Description=sd-wan controller
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/sdwan-control run --data-dir /var/lib/sdwan-control --agent-binary /usr/local/bin/sdwan-agent
Restart=always
RestartSec=3
# The controller only serves HTTPS and edits its own database; it needs no
# network privileges of its own and never touches this machine's routing.
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/sdwan-control
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now sdwan-control.service
sleep 2
systemctl --no-pager --lines=5 status sdwan-control.service || true

PORT="${LISTEN##*:}"
cat <<EOF

Controller is up.

  console      $PUBLIC_URL
  fingerprint  $(sdwan-control fingerprint --data-dir /var/lib/sdwan-control)

Open the console, sign in, and use "Add node" to get the one-line command for
each new machine. Allow inbound TCP ${PORT} for the control plane, and inbound
UDP 51820-52820 on any node that will be the listening end of a fiber.

Your browser will warn about the self-signed certificate the first time. That is
expected: agents verify it by fingerprint rather than by a certificate authority.
EOF
