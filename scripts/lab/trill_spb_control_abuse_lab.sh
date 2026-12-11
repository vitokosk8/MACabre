#!/usr/bin/env bash
# TRILL control abuse lab (Linux only, needs root). Wire-format check of forged TRILL-encapsulated data frames over a
# direct link. No RBridge, no IS-IS and no campus are involved. SPB is not covered.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's TRILL module. It sends three TRILL data frames (EtherType 0x22F3) from the claimed RBridge
#             MAC 02:00:00:00:00:c0, to the next hop 02:00:00:00:00:c1, with ingress nickname 0x0002, egress nickname
#             0x0003, hop count 20, and an inner frame from the end station 02:00:00:00:00:e1.
#   receiver: a host that captures the frames and decodes the outer Ethernet header, the 6-octet TRILL header and
#             the inner source MAC with its own parser, written in the lab (it does not import MACabre).
#
# What this lab shows: that the frames leave the attacker with the layout the module builds, claiming the chosen
# ingress nickname and carrying the chosen inner source.
#
# What it does NOT show: whether an RBridge learns the inner source behind the forged ingress nickname or forwards
# frames for it to the claimed RBridge. That needs a real TRILL campus. The TRILL EtherType and the bit positions of
# the first header word are not verified against the sources used, so the receiver checks only the bytes the module
# writes and marks that as not verified.
#
# Exit codes:
#   1  the receiver decoded all three frames with the chosen ingress nickname, egress nickname, hop count and inner
#      source. This is the only outcome on this topology. It is "not validated" for a real campus.
#   2  fewer frames were decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real TRILL campus.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/trill_spb_control_abuse_lab.sh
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
ATTACKER_MAC="02:00:00:00:00:c0"
RECEIVER_MAC="02:00:00:00:00:c1"
INNER_SOURCE="02:00:00:00:00:e1"
INGRESS_HEX="0x0002"
EGRESS_HEX="0x0003"
HOP_COUNT=20
FRAME_COUNT=3
INTERVAL=0.3
RUN_SECONDS=8
WORK="$(mktemp -d)"

stop_lab() {
    for ns in attacker receiver; do
        ip netns del "$ns" 2>/dev/null || true
    done
}
cleanup() {
    stop_lab
    rm -rf "$WORK"
}
trap cleanup EXIT

stop_lab

ip netns add attacker
ip netns add receiver
ip link add a-att type veth peer name r-recv
ip link set a-att netns attacker
ip link set r-recv netns receiver

ip netns exec attacker ip link set lo up
ip netns exec attacker ip link set a-att address "$ATTACKER_MAC"
ip netns exec attacker ip link set a-att up
ip netns exec receiver ip link set lo up
ip netns exec receiver ip link set r-recv address "$RECEIVER_MAC"
ip netns exec receiver ip link set r-recv up

# The receiver decodes TRILL data frames from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import sys, time, struct
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
LOG = []

def mac(b):
    return ":".join(f"{x:02x}" for x in b)

def handle(p):
    raw = bytes(p)
    # Outer Ethernet 14, TRILL header 6, then the inner Ethernet frame. EtherType 0x22F3 is checked.
    if raw[12:14] != b"\x22\xf3" or len(raw) < 14 + 6 + 14:
        return
    word, egress, ingress = struct.unpack_from(">HHH", raw, 14)
    version = word >> 14
    multi = (word >> 11) & 1
    hop = word & 0x3F
    inner_src = mac(raw[14 + 6 + 6:14 + 6 + 12])
    LOG.append(f"trill version={version} ingress=0x{ingress:04x} egress=0x{egress:04x} hop={hop} "
               f"multi={multi} inner_src={inner_src}")

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("".join(line + "\n" for line in LOG))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends ${FRAME_COUNT} TRILL data frames"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.trill_spb_control_abuse import TrillConfig, run_trill_abuse
stats = run_trill_abuse(
    TrillConfig(iface="a-att", source_mac="'"$ATTACKER_MAC"'", next_hop="'"$RECEIVER_MAC"'",
                egress_nickname='"$EGRESS_HEX"', ingress_nickname='"$INGRESS_HEX"', hop_count='"$HOP_COUNT"',
                inner_source="'"$INNER_SOURCE"'", count='"$FRAME_COUNT"', interval='"$INTERVAL"'),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  TRILL frames sent: $SENT"
wait "$RX_PID" 2>/dev/null || true
echo

echo "Phase 2: what the receiver decoded"
if [[ -s "$WORK/rx-log" ]]; then
    sed 's/^/  /' "$WORK/rx-log"
else
    echo "  nothing decoded"
    tail -n 3 "$WORK/receiver.err" | sed 's/^/    /'
fi
echo

EXPECTED="trill version=0 ingress=$INGRESS_HEX egress=$EGRESS_HEX hop=$HOP_COUNT multi=0 inner_src=$INNER_SOURCE"
DECODED="$(grep -cFx "$EXPECTED" "$WORK/rx-log" 2>/dev/null || true)"
DECODED="${DECODED:-0}"

if [[ "$SENT" -lt 1 || "$DECODED" -lt "$FRAME_COUNT" ]]; then
    echo "Exchange: the receiver did not decode all ${FRAME_COUNT} frames with the chosen nicknames, hop count and inner source. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded ${DECODED} TRILL data frame(s) claiming ingress nickname ${INGRESS_HEX}, egress nickname ${EGRESS_HEX} and inner source ${INNER_SOURCE}. This shows the frames leave the attacker as built. No RBridge or campus was involved, so whether the forged ingress nickname is learned or forwarded is not tested. Not validated for a real TRILL campus."
exit 1
