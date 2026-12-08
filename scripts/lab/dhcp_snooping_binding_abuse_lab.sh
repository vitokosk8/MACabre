#!/usr/bin/env bash
# DHCP snooping binding abuse lab (Linux only, needs root). Delivery check only.
#
# Topology, a direct veth link with no switch in between:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's DHCP binding sender. It sends one DHCPREQUEST that writes the client MAC
#             02:00:00:00:00:80 and requests 10.96.0.50, then one DHCPRELEASE for the same client.
#   receiver: sniffs UDP port 67 and checks each message: the request must carry the chosen client
#             MAC and requested address, the release the chosen client address in ciaddr.
#
# What this lab shows: that both messages leave the attacker with the chosen client identity
# and reach a host unchanged.
#
# What it does NOT show: whether a switch records a binding from the request, removes one on the
# release, or drops either because the Ethernet source does not match the client MAC. A Linux
# bridge does no DHCP snooping, and a direct link has no switch at all. The binding question needs
# a switch with DHCP snooping on the port under test, the attacker on an untrusted port, and the
# binding table read before and after.
#
# Exit codes:
#   1  both messages were delivered with the chosen fields. This is the only outcome on this
#      topology. It is "not validated" for binding changes: it proves delivery, not an entry.
#   2  a message did not reach the receiver with its fields, or a required tool is missing. The
#      delivery check is unreliable, so do not use the result.
#   0  is never produced here; it is reserved for a switch run that shows the binding change.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/dhcp_snooping_binding_abuse_lab.sh
#
# Requirements: iproute2 (ip) and the project virtualenv (.venv). Override the interpreter with
# PYTHON=/path/to/python.

set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "This lab needs root: run it with sudo." >&2
    exit 1
fi
if ! command -v ip >/dev/null 2>&1; then
    echo "Missing required tool: ip" >&2
    exit 2
fi

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
ATTACKER_MAC="02:00:00:00:00:90"
RECEIVER_MAC="02:00:00:00:00:91"
CLIENT_MAC="02:00:00:00:00:80"
CLIENT_IP="10.96.0.50"
SERVER_IP="10.96.0.1"
LISTEN_SECONDS=8
WORK="$(mktemp -d)"

stop_lab() {
    for ns in receiver attacker; do
        ip netns del "$ns" 2>/dev/null || true
    done
}
cleanup() {
    stop_lab
    rm -rf "$WORK"
}
trap cleanup EXIT

stop_lab

ip netns add receiver
ip netns add attacker
ip link add h-att type veth peer name h-rcv
ip link set h-att netns attacker
ip link set h-rcv netns receiver

ip netns exec receiver ip link set lo up
ip netns exec receiver ip link set h-rcv address "$RECEIVER_MAC"
ip netns exec receiver ip link set h-rcv up
ip netns exec attacker ip link set lo up
ip netns exec attacker ip link set h-att address "$ATTACKER_MAC"
ip netns exec attacker ip link set h-att up

# Reads each DHCP client message on UDP 67 and reports whether it is a request for the chosen
# client and address, and whether it is a release for the chosen client address.
cat > "$WORK/classify.py" <<'EOF'
import sys
from scapy.all import BOOTP, DHCP, IP, UDP, sniff

wait, client_mac, client_ip = float(sys.argv[1]), sys.argv[2], sys.argv[3]
chaddr_expected = bytes.fromhex(client_mac.replace(":", ""))
found = {"request": 0, "release": 0}

def option(packet, name):
    return next((v for k, v in packet[DHCP].options if k == name), None)

def got(packet):
    if not (packet.haslayer(BOOTP) and packet.haslayer(DHCP) and packet.haslayer(UDP)):
        return
    if packet[UDP].dport != 67 or packet[BOOTP].chaddr[:6] != chaddr_expected:
        return
    kind = option(packet, "message-type")
    if kind == 3 and option(packet, "requested_addr") == client_ip:
        found["request"] += 1
    elif kind == 7 and packet[BOOTP].ciaddr == client_ip:
        found["release"] += 1

sniff(iface="h-rcv", prn=got, store=False, timeout=wait)
print(f"request {found['request']}")
print(f"release {found['release']}")
EOF

ip netns exec receiver "$PY" "$WORK/classify.py" "$LISTEN_SECONDS" "$CLIENT_MAC" "$CLIENT_IP" \
    >"$WORK/counts" 2>"$WORK/receiver.err" &
RECEIVER_PID=$!
sleep 2

echo "Phase 1: send one DHCPREQUEST and one DHCPRELEASE for client $CLIENT_MAC / $CLIENT_IP from $ATTACKER_MAC"
ATTACK_CODE='
import threading
from macabre.attacks.dhcp_snooping_binding_abuse import DhcpSnoopingBindingAbuseConfig, run_dhcp_snooping_binding_abuse
total = 0
for mode in ("request", "release"):
    stats = run_dhcp_snooping_binding_abuse(
        DhcpSnoopingBindingAbuseConfig(
            iface="h-att",
            mode=mode,
            client_mac="'"$CLIENT_MAC"'",
            client_ip="'"$CLIENT_IP"'",
            server_ip="'"$SERVER_IP"'",
            count=1,
            interval=0.5,
        ),
        threading.Event(),
        lambda _s: None,
    )
    total += stats.sent
print(total)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$ATTACK_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  messages sent: $SENT"
wait "$RECEIVER_PID" 2>/dev/null || true
echo

echo "Phase 2: delivery at the receiver"
sed 's/^/  /' "$WORK/counts"
REQUESTS="$(awk '$1 == "request" {print $2}' "$WORK/counts")"
RELEASES="$(awk '$1 == "release" {print $2}' "$WORK/counts")"
echo

if [[ "$SENT" != "2" || "${REQUESTS:-0}" -lt 1 || "${RELEASES:-0}" -lt 1 ]]; then
    echo "Delivery: a message did not reach the receiver with its fields (sent: $SENT, requests: ${REQUESTS:-0}, releases: ${RELEASES:-0}). Result unreliable."
    echo "  attacker error (last lines):"
    tail -n 3 "$WORK/attacker.err" | sed 's/^/    /'
    echo "  receiver error (last lines):"
    tail -n 3 "$WORK/receiver.err" | sed 's/^/    /'
    exit 2
fi

echo "Result: one DHCPREQUEST and one DHCPRELEASE for client $CLIENT_MAC / $CLIENT_IP were delivered with their fields over a direct link. This shows delivery only. No switch was in the path, so no binding was created or removed, and the snooping decision is not tested here. Not validated for binding changes."
exit 1
