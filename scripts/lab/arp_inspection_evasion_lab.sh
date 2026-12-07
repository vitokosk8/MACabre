#!/usr/bin/env bash
# ARP inspection evasion lab (Linux only, needs root). Delivery check only.
#
# Topology, all in one plain Linux bridge (the LAN, no VLAN filtering, no ARP inspection):
#
#   receiver: a host that sniffs the LAN and classifies each ARP frame by the variant it matches.
#   attacker: MACabre's ARP inspection evasion sender, sending every variant once.
#
# What this lab shows: that the variants leave the attacker, cross the segment and reach a host
# in the expected form (request, reply, mac-mismatch, unbound-ip, tagged).
#
# What it does NOT show: whether any switch's Dynamic ARP Inspection accepts or drops a variant.
# A Linux bridge does no ARP inspection, so it forwards every variant. The real question needs a
# DAI-capable switch with DHCP snooping bindings and the attacker on an untrusted port. That run
# is not done by this lab.
#
# Exit codes:
#   1  every variant was delivered. This is the only outcome on this topology. It is "not
#      validated" for DAI: it proves delivery, not evasion.
#   2  a variant did not reach the receiver, or a required tool is missing. The delivery check is
#      unreliable, so do not use the result.
#   0  is never produced here; it is reserved for a DAI-capable switch run.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/arp_inspection_evasion_lab.sh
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
ATTACKER_MAC="02:00:00:00:00:30"
ATTACKER_IP="10.95.0.30"
RECEIVER_MAC="02:00:00:00:00:20"
TARGET_IP="10.95.0.1"
DECOY_MAC="02:00:00:00:00:ee"
UNBOUND_IP="10.95.0.200"
LISTEN_SECONDS=8
WORK="$(mktemp -d)"

stop_lab() {
    for ns in receiver attacker lan; do
        ip netns del "$ns" 2>/dev/null || true
    done
}
cleanup() {
    stop_lab
    rm -rf "$WORK"
}
trap cleanup EXIT

stop_lab

ip netns add lan
ip netns add receiver
ip netns add attacker

for pair in "rcv:receiver" "att:attacker"; do
    name="${pair%%:*}"
    ns="${pair##*:}"
    ip link add "p-$name" type veth peer name "h-$name"
    ip link set "h-$name" netns "$ns"
    ip link set "p-$name" netns lan
done

ip netns exec lan ip link add br0 type bridge
ip netns exec lan ip link set br0 up
for name in rcv att; do
    ip netns exec lan ip link set "p-$name" master br0
    ip netns exec lan ip link set "p-$name" up
done

ip netns exec receiver ip link set lo up
ip netns exec receiver ip link set h-rcv address "$RECEIVER_MAC"
ip netns exec receiver ip link set h-rcv up
ip netns exec attacker ip link set lo up
ip netns exec attacker ip link set h-att address "$ATTACKER_MAC"
ip netns exec attacker ip link set h-att up

# Classifies each captured ARP frame into one variant and prints one count line per variant.
cat > "$WORK/classify.py" <<'EOF'
import sys
from collections import Counter
from scapy.all import ARP, Dot1Q, Ether, sniff

decoy, unbound, wait = sys.argv[1], sys.argv[2], float(sys.argv[3])
seen = Counter()

def variant(packet):
    if packet.haslayer(Dot1Q):
        return "tagged"
    arp = packet[ARP]
    if arp.op == 2:
        return "reply"
    if arp.hwsrc.lower() == decoy.lower():
        return "mac-mismatch"
    if arp.psrc == unbound:
        return "unbound-ip"
    if arp.op == 1 and packet[Ether].src.lower() == arp.hwsrc.lower():
        return "request"
    return "other"

def got(packet):
    if packet.haslayer(ARP):
        seen[variant(packet)] += 1

sniff(iface="h-rcv", prn=got, store=False, timeout=wait)
for name in ("request", "reply", "mac-mismatch", "unbound-ip", "tagged"):
    print(f"{name} {seen[name]}")
EOF

ip netns exec receiver "$PY" "$WORK/classify.py" "$(printf '%s' "$DECOY_MAC")" "$UNBOUND_IP" "$LISTEN_SECONDS" \
    >"$WORK/counts" 2>"$WORK/receiver.err" &
RECEIVER_PID=$!
sleep 2

echo "Phase 1: send each variant once from $ATTACKER_MAC / $ATTACKER_IP on the bridge"
ATTACK_CODE='
import threading
from macabre.attacks.arp_inspection_evasion import ArpInspectionEvasionConfig, run_arp_inspection_evasion
stats = run_arp_inspection_evasion(
    ArpInspectionEvasionConfig(
        iface="h-att",
        sender_mac="'"$ATTACKER_MAC"'",
        sender_ip="'"$ATTACKER_IP"'",
        target_ip="'"$TARGET_IP"'",
        decoy_mac="'"$DECOY_MAC"'",
        unbound_ip="'"$UNBOUND_IP"'",
        frames_per_variant=1,
        interval=0.5,
    ),
    threading.Event(),
    lambda _s: None,
)
print(sum(stats.sent.values()))
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$ATTACK_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  frames sent: $SENT"
wait "$RECEIVER_PID" 2>/dev/null || true
echo

echo "Phase 2: delivery at the receiver"
cat "$WORK/counts" | sed 's/^/  /'
MISSING=0
for name in request reply mac-mismatch unbound-ip tagged; do
    count="$(awk -v n="$name" '$1 == n {print $2}' "$WORK/counts")"
    if [[ -z "$count" || "$count" -lt 1 ]]; then
        MISSING=1
    fi
done
echo

if [[ "$SENT" != "5" || "$MISSING" -eq 1 ]]; then
    echo "Delivery: a variant did not reach the receiver (sent: $SENT). Result unreliable."
    echo "  attacker error (last lines):"
    tail -n 3 "$WORK/attacker.err" | sed 's/^/    /'
    echo "  receiver error (last lines):"
    tail -n 3 "$WORK/receiver.err" | sed 's/^/    /'
    exit 2
fi

echo "Result: all 5 variants were delivered across a plain Linux bridge. This shows delivery only. A Linux bridge does no ARP inspection, so the evasion question is not tested here. Not validated for DAI."
exit 1
