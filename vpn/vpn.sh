#!/usr/bin/env bash
# vpn.sh - Surfshark (or any ovpn/wg config) helper for redteam scans.
#
# Usage:
#   ./vpn.sh up wg   /path/to/surfshark-wg.conf     # WireGuard (recommended)
#   ./vpn.sh up ovpn /path/to/surfshark.ovpn [userfile]
#   ./vpn.sh down
#   ./vpn.sh status
#   ./vpn.sh ip                                    # show current egress IP
#
# For OpenVPN, "userfile" is a text file with VPN username on line 1
# and VPN password on line 2 (Surfshark: Dashboard -> Account -> VPN credentials).
set -euo pipefail

CONF_DIR="$(cd "$(dirname "$0")" && pwd)"
OVPN_LOG=/tmp/redteam-openvpn.log
OVPN_PIDFILE=/tmp/redteam-openvpn.pid

egress_ip() {
    timeout 10 curl -s https://api.ipify.org || echo "(lookup failed)"
}

case "${1:-help}" in
  up)
    kind="${2:-}"; conf="${3:-}"
    [[ -n "$kind" && -n "$conf" ]] || { echo "usage: $0 up wg|ovpn <config> [userfile]"; exit 1; }
    [[ -f "$conf" ]] || conf="$CONF_DIR/$conf"   # allow bare filename from vpn/ dir
    [[ -f "$conf" ]] || { echo "config not found: $3"; exit 1; }
    case "$kind" in
      wg)
        echo "[*] bringing up WireGuard ($conf)..."
        sudo wg-quick up "$conf"
        sleep 2
        echo "[*] egress IP now: $(egress_ip)"
        ;;
      ovpn)
        userfile="${4:-}"
        [[ -n "$userfile" && -f "$userfile" ]] || userfile="$CONF_DIR/vpn-creds.txt"
        args=(--config "$conf" --daemon --writepid "$OVPN_PIDFILE" --log "$OVPN_LOG")
        [[ -f "$userfile" ]] && args+=(--auth-user-pass "$userfile")
        echo "[*] starting OpenVPN ($conf)..."
        sudo openvpn "${args[@]}"
        echo "[*] waiting for tunnel..."
        for _ in $(seq 1 15); do
            sleep 2
            ip=$(egress_ip)
            [[ "$ip" != "(lookup failed)" ]] && { echo "[*] egress IP now: $ip"; exit 0; }
        done
        echo "[!] tunnel not confirmed; check $OVPN_LOG"; exit 1
        ;;
      *) echo "unknown kind: $kind (use wg or ovpn)"; exit 1 ;;
    esac
    ;;
  down)
    if [[ -f "$OVPN_PIDFILE" ]] && sudo kill -0 "$(cat "$OVPN_PIDFILE")" 2>/dev/null; then
        echo "[*] stopping OpenVPN"
        sudo kill "$(cat "$OVPN_PIDFILE")" && rm -f "$OVPN_PIDFILE"
    fi
    # tear down any wg interfaces
    for iface in $(wg interfaces 2>/dev/null); do
        echo "[*] bringing down $iface"
        sudo wg-quick down "$iface"
    done
    echo "[*] egress IP now: $(egress_ip)"
    ;;
  status)
    if wg interfaces 2>/dev/null | grep -q .; then
        echo "=== WireGuard ==="; sudo wg show
    fi
    if [[ -f "$OVPN_PIDFILE" ]] && sudo kill -0 "$(cat "$OVPN_PIDFILE")" 2>/dev/null; then
        echo "=== OpenVPN (pid $(cat "$OVPN_PIDFILE")) ==="
        tail -3 "$OVPN_LOG" 2>/dev/null || true
    fi
    [[ -z "${WG_INTERFACES:-}" ]] && ! wg interfaces 2>/dev/null | grep -q . && \
        ! { [[ -f "$OVPN_PIDFILE" ]] && sudo kill -0 "$(cat "$OVPN_PIDFILE")" 2>/dev/null; } \
        && echo "no VPN active"
    echo "egress IP: $(egress_ip)"
    ;;
  ip)
    egress_ip; echo
    ;;
  *)
    sed -n '2,12p' "$0"
    ;;
esac
