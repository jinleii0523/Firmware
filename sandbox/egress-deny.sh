#!/usr/bin/env bash
# SC-1.1 / SC-1.2: Egress-deny containment script for Linux sandbox worker containers.
# Drops all non-loopback outbound packets when CAP_NET_ADMIN is scoped at init.
set -euo pipefail

if command -v iptables >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
  iptables -P OUTPUT DROP
  iptables -A OUTPUT -o lo -j ACCEPT
  iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
  echo "[Unit42-FirmwareX] Sandbox egress-deny policy applied (loopback-only)."
else
  echo "[Unit42-FirmwareX] Running unprivileged; relying on Docker internal:true network + runtime egress guard."
fi
