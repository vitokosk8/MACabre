#!/usr/bin/env bash
# VLAN translation abuse lab (Linux only, needs root). Delivery check only.
#
# Topology, one plain Linux bridge (no VLAN filtering, no VLAN translation):
#
#   receiver: sniffs the segment and counts the tagged ARP probes it gets, by VLAN ID.
#   attacker: MACabre's VLAN translation abuse sender, one probe for each source VLAN (10, 20).
#
# What this lab shows: that a probe tagged with each source VLAN leaves the attacker and reaches
# a host with its VLAN ID unchanged.
#
# What it does NOT show: whether a switch translates a source VLAN into another VLAN, or whether
# a translation rule maps two VLANs onto one ID. A plain Linux bridge does no translation, and
# the lab kernel has no VLAN-filtering bridge to emulate it. The translation question needs a
# switch with a translation table, the attacker on the port under test, and the far side of that
# port in the target VLAN.
#
# Exit codes:
#   1  every probe was delivered with its VLAN unchanged. This is the only outcome on this
#      topology. It is "not validated" for translation: it proves delivery, not a mapping.
#   2  a probe did not reach the receiver with its VLAN, or a required tool is missing. The
#      delivery check is unreliable, so do not use the result.
#   0  is never produced here; it is reserved for a switch run that shows the translation.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/vlan_translation_abuse_lab.sh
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
ATTACKER_MAC="02:00:00:00:00:40"
RECEIVER_MAC="02:00:00:00:00:41"
SOURCE_VLANS="10,20"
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

# Counts the tagged ARP probes per VLAN ID and prints one line per source VLAN.
cat > "$WORK/classify.py" <<'EOF'
import sys
from collections import Counter
from scapy.all import ARP, Dot1Q, sniff

wait = float(sys.argv[1])
seen = Counter()

def got(packet):
    if packet.haslayer(Dot1Q) and packet.haslayer(ARP):
        seen[packet[Dot1Q].vlan] += 1

sniff(iface="h-rcv", prn=got, store=False, timeout=wait)
for vlan in sys.argv[2].split(","):
    print(f"{vlan} {seen[int(vlan)]}")
EOF

ip netns exec receiver "$PY" "$WORK/classify.py" "$LISTEN_SECONDS" "$SOURCE_VLANS" \
    >"$WORK/counts" 2>"$WORK/receiver.err" &
RECEIVER_PID=$!
sleep 2

echo "Phase 1: send one probe per source VLAN ($SOURCE_VLANS) from $ATTACKER_MAC on the bridge"
ATTACK_CODE='
import threading
from macabre.attacks.vlan_translation_abuse import VlanTranslationAbuseConfig, run_vlan_translation_abuse
stats = run_vlan_translation_abuse(
    VlanTranslationAbuseConfig(iface="h-att", source_vlans=(10, 20), frames_per_vlan=1, interval=0.5),
    threading.Event(),
    lambda _s: None,
)
print(sum(stats.sent.values()))
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$ATTACK_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  probes sent: $SENT"
wait "$RECEIVER_PID" 2>/dev/null || true
echo

echo "Phase 2: delivery at the receiver, by VLAN ID"
sed 's/^/  /' "$WORK/counts"
MISSING=0
for vlan in 10 20; do
    count="$(awk -v v="$vlan" '$1 == v {print $2}' "$WORK/counts")"
    if [[ -z "$count" || "$count" -lt 1 ]]; then
        MISSING=1
    fi
done
echo

if [[ "$SENT" != "2" || "$MISSING" -eq 1 ]]; then
    echo "Delivery: a probe did not reach the receiver with its VLAN (sent: $SENT). Result unreliable."
    echo "  attacker error (last lines):"
    tail -n 3 "$WORK/attacker.err" | sed 's/^/    /'
    echo "  receiver error (last lines):"
    tail -n 3 "$WORK/receiver.err" | sed 's/^/    /'
    exit 2
fi

echo "Result: both probes (VLAN 10 and VLAN 20) were delivered with their VLAN unchanged across a plain Linux bridge. This shows delivery only. A plain bridge does no translation, so the mapping question is not tested here. Not validated for translation."
exit 1
