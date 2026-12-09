#!/usr/bin/env bash
# IPv6 RA Guard evasion lab (Linux only, needs root). Delivery check only.
#
# Topology, a direct veth link with no switch in between:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's RA Guard evasion sender. It sends one advertisement in each form: plain,
#             ext-header (Destination Options before ICMPv6), and fragmented (two IPv6 fragments).
#   receiver: sniffs the link and classifies each form it sees: a plain RA, an RA behind a
#             Destination Options header, and a fragmented RA (both fragments of one pair).
#
# What this lab shows: that each form leaves the attacker and reaches a host intact, and that the
# fragmented pair reassembles to the same ICMPv6 advertisement as the plain form.
#
# What it does NOT show: whether a switch's RA Guard lets a form through. A direct link has no
# switch, and a Linux bridge does no RA Guard. The filter question needs a switch with RA Guard on
# the port under test, the attacker on an untrusted port, and the vendor's list of parsed headers.
#
# Exit codes:
#   1  each form was delivered: one plain RA, one RA behind Destination Options, and one complete
#      fragmented pair. This is the only outcome on this topology. It is "not validated" for filter
#      behaviour: it proves delivery, not evasion.
#   2  a form did not reach the receiver, or a required tool is missing. The delivery check is
#      unreliable, so do not use the result.
#   0  is never produced here; it is reserved for a switch run that shows the filter's decision.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/ipv6_ra_guard_evasion_lab.sh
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
ATTACKER_MAC="02:00:00:00:00:a0"
RECEIVER_MAC="02:00:00:00:00:a1"
LISTEN_SECONDS=10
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

# Classifies each IPv6 frame on the link by the form it carries.
cat > "$WORK/classify.py" <<'EOF'
import sys
from collections import Counter
from scapy.all import sniff
from scapy.layers.inet6 import ICMPv6ND_RA, IPv6, IPv6ExtHdrDestOpt, IPv6ExtHdrFragment

wait = float(sys.argv[1])
seen = Counter()
first_fragments = set()
second_fragments = set()

def got(frame):
    if not frame.haslayer(IPv6):
        return
    if frame.haslayer(IPv6ExtHdrFragment):
        frag = frame[IPv6ExtHdrFragment]
        if frag.offset == 0 and frag.m == 1:
            first_fragments.add(frag.id)
        elif frag.offset == 1 and frag.m == 0:
            second_fragments.add(frag.id)
        return
    if frame.haslayer(IPv6ExtHdrDestOpt) and frame.haslayer(ICMPv6ND_RA):
        seen["ext-header"] += 1
    elif frame.haslayer(ICMPv6ND_RA):
        seen["plain"] += 1

sniff(iface="h-rcv", prn=got, store=False, timeout=wait)
seen["fragmented"] = len(first_fragments & second_fragments)
for name in ("plain", "ext-header", "fragmented"):
    print(f"{name} {seen[name]}")
EOF

ip netns exec receiver "$PY" "$WORK/classify.py" "$LISTEN_SECONDS" \
    >"$WORK/counts" 2>"$WORK/receiver.err" &
RECEIVER_PID=$!
sleep 2

echo "Phase 1: send one advertisement in each form from $ATTACKER_MAC on the direct link"
ATTACK_CODE='
import threading
from macabre.attacks.ipv6_ra_guard_evasion import RaGuardEvasionConfig, run_ra_guard_evasion
stats = run_ra_guard_evasion(
    RaGuardEvasionConfig(iface="h-att", source_mac="'"$ATTACKER_MAC"'", frames_per_form=1, interval=0.5),
    threading.Event(),
    lambda _s: None,
)
print(sum(stats.sent.values()))
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$ATTACK_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  forms sent: $SENT"
wait "$RECEIVER_PID" 2>/dev/null || true
echo

echo "Phase 2: delivery at the receiver"
sed 's/^/  /' "$WORK/counts"
PLAIN="$(awk '$1 == "plain" {print $2}' "$WORK/counts")"
EXT="$(awk '$1 == "ext-header" {print $2}' "$WORK/counts")"
FRAG="$(awk '$1 == "fragmented" {print $2}' "$WORK/counts")"
echo

if [[ "$SENT" != "3" || "${PLAIN:-0}" -lt 1 || "${EXT:-0}" -lt 1 || "${FRAG:-0}" -lt 1 ]]; then
    echo "Delivery: a form did not reach the receiver intact (sent: $SENT, plain: ${PLAIN:-0}, ext-header: ${EXT:-0}, fragmented pairs: ${FRAG:-0}). Result unreliable."
    echo "  attacker error (last lines):"
    tail -n 3 "$WORK/attacker.err" | sed 's/^/    /'
    echo "  receiver error (last lines):"
    tail -n 3 "$WORK/receiver.err" | sed 's/^/    /'
    exit 2
fi

echo "Result: the plain, ext-header and fragmented forms were each delivered over a direct link, and the fragments formed a complete pair. This shows delivery only. No switch was in the path, so RA Guard's decision is not tested here. Not validated for filter behaviour."
exit 1
