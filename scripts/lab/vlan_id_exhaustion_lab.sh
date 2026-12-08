#!/usr/bin/env bash
# VLAN ID exhaustion lab (Linux only, needs root). Delivery check only.
#
# Topology, one plain Linux bridge (no VLAN filtering, no dynamic VLAN creation):
#
#   receiver: sniffs the segment and counts the distinct VLAN IDs of the tagged ARP probes it gets.
#   attacker: MACabre's VLAN ID exhaustion sender, one probe for each VLAN in the run (100 to 107).
#
# What this lab shows: that one probe per VLAN ID leaves the attacker and reaches a host with its
# VLAN ID unchanged, for every ID in the run.
#
# What it does NOT show: whether a switch creates VLANs from the probes, how many it creates, or
# when it hits its VLAN limit. A plain Linux bridge creates no VLANs and has no limit to hit. The
# exhaustion question needs a switch that creates VLANs dynamically on the port under test, and a
# count of the VLANs it holds before and after the run.
#
# Exit codes:
#   1  every VLAN ID in the run was delivered. This is the only outcome on this topology. It is
#      "not validated" for exhaustion: it proves delivery, not resource use.
#   2  a VLAN ID did not reach the receiver, or a required tool is missing. The delivery check is
#      unreliable, so do not use the result.
#   0  is never produced here; it is reserved for a switch run that shows the resource limit.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/vlan_id_exhaustion_lab.sh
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
ATTACKER_MAC="02:00:00:00:00:50"
RECEIVER_MAC="02:00:00:00:00:51"
FIRST_VLAN=100
COUNT=8
LISTEN_SECONDS=10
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

# Records each distinct VLAN ID seen on tagged ARP probes, and prints the count of the expected IDs.
cat > "$WORK/classify.py" <<'EOF'
import sys
from scapy.all import ARP, Dot1Q, sniff

first, count, wait = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
expected = set(range(first, first + count))
seen = set()

def got(packet):
    if packet.haslayer(Dot1Q) and packet.haslayer(ARP) and packet[Dot1Q].vlan in expected:
        seen.add(packet[Dot1Q].vlan)

sniff(iface="h-rcv", prn=got, store=False, timeout=wait)
print(f"delivered {len(seen)} of {count}")
EOF

ip netns exec receiver "$PY" "$WORK/classify.py" "$FIRST_VLAN" "$COUNT" "$LISTEN_SECONDS" \
    >"$WORK/counts" 2>"$WORK/receiver.err" &
RECEIVER_PID=$!
sleep 2

echo "Phase 1: send one probe for each VLAN $FIRST_VLAN to $((FIRST_VLAN + COUNT - 1)) from $ATTACKER_MAC on the bridge"
ATTACK_CODE='
import threading
from macabre.attacks.vlan_id_exhaustion import VlanIdExhaustionConfig, run_vlan_id_exhaustion
stats = run_vlan_id_exhaustion(
    VlanIdExhaustionConfig(iface="h-att", first_vlan='"$FIRST_VLAN"', count='"$COUNT"', interval=0.3),
    threading.Event(),
    lambda _s: None,
)
print(stats.sent)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$ATTACK_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  probes sent: $SENT"
wait "$RECEIVER_PID" 2>/dev/null || true
echo

echo "Phase 2: delivery at the receiver"
echo "  $(cat "$WORK/counts")"
DELIVERED="$(awk '{print $2}' "$WORK/counts")"
echo

if [[ "$SENT" != "$COUNT" || "$DELIVERED" != "$COUNT" ]]; then
    echo "Delivery: not every VLAN ID reached the receiver (sent: $SENT, delivered: ${DELIVERED:-none}). Result unreliable."
    echo "  attacker error (last lines):"
    tail -n 3 "$WORK/attacker.err" | sed 's/^/    /'
    echo "  receiver error (last lines):"
    tail -n 3 "$WORK/receiver.err" | sed 's/^/    /'
    exit 2
fi

echo "Result: all $COUNT VLAN IDs were delivered with their ID unchanged across a plain Linux bridge. This shows delivery only. A plain bridge creates no VLANs and has no limit, so exhaustion is not tested here. Not validated for resource use."
exit 1
