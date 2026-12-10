#!/usr/bin/env bash
# G.8032 ERPS control spoofing lab (Linux only, needs root). Wire-format check of forged R-APS messages
# over a direct link.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's G.8032 module. It sends R-APS (SF) for ring 1 with the MEL set to 7.
#   receiver: a host that captures the frames and decodes them with its own parser, written in the
#             lab (it does not import MACabre). It checks the R-APS destination for the ring ID,
#             EtherType 0x8902, the OAM header fields (OpCode 40, flags 0, first TLV offset 32), the
#             request nibble and the end TLV, and writes what it decoded.
#
# What this lab shows: that the R-APS messages leave the attacker in the layout the module builds for
# the ring the operator chose.
#
# What it does NOT show: any ring node behaviour. A ring node runs its own protection state machine;
# a Linux host does not. Whether a node unblocks a port or moves the block is not tested here. The
# bit positions of the request and RB flag and the node ID placement are taken from the module, not
# checked against a standard copy.
#
# Exit codes:
#   1  the receiver decoded at least one valid R-APS (SF) for ring 1. This is the only outcome on this
#      topology. It is "not validated" for a real ring node.
#   2  no valid R-APS message was decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real ring node.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/g8032_erps_control_spoofing_lab.sh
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
RING_ID=1
MD_LEVEL=7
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

# The receiver decodes R-APS messages from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import sys, time
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
LOG = []

def decode(raw):
    if len(raw) != 14 + 37 or raw[12:14] != b"\x89\x02":
        return None
    dst = raw[0:6]
    if dst[0:5] != bytes.fromhex("0119a70000"):
        return None
    ring = dst[5]
    pdu = raw[14:]
    if pdu[1] != 40 or pdu[2] != 0 or pdu[3] != 32 or pdu[36] != 0:
        return None
    if pdu[0] & 0x1F != 0:
        return None
    request = {0b1011: "SF", 0b0000: "NR"}.get(pdu[4] >> 4)
    if request is None:
        return None
    node = pdu[5:11].hex(":")
    return ring, request, pdu[0] >> 5, node

def handle(p):
    decoded = decode(bytes(p))
    if decoded is not None:
        ring, request, mel, node = decoded
        LOG.append(f"ring={ring} request={request} mel={mel} node={node}")

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("\n".join(LOG) + ("\n" if LOG else ""))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends R-APS (SF) for ring ${RING_ID}"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.g8032_erps_control_spoofing import RapsConfig, run_g8032_raps
stats = run_g8032_raps(
    RapsConfig(iface="a-att", ring_id='"$RING_ID"', request="SF", md_level='"$MD_LEVEL"',
               source_mac="'"$ATTACKER_MAC"'", count=3, interval=0.5),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  R-APS messages sent: $SENT"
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

EXPECTED="ring=$RING_ID request=SF mel=$MD_LEVEL node=02:00:00:00:00:c0"
DECODED="$(grep -cFx "$EXPECTED" "$WORK/rx-log" 2>/dev/null || echo 0)"

if [[ "$SENT" -lt 1 || "$DECODED" -lt 1 ]]; then
    echo "Exchange: no valid R-APS (SF) for ring $RING_ID was decoded. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded $DECODED valid R-APS (SF) message(s) for ring $RING_ID, 51-octet frames. This shows the messages leave the attacker in the module's layout. No ring node was involved, so whether a node unblocks a port is not tested. Not validated for a real ring node."
exit 1
