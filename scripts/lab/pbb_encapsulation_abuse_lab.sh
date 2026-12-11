#!/usr/bin/env bash
# 802.1ah PBB encapsulation abuse lab (Linux only, needs root). Wire-format check of MAC-in-MAC frames with a
# chosen backbone VLAN and I-SID over a direct link. No PBB edge, no core and no key are involved.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's PBB module. It sends three frames with a B-TAG (VID 100), an I-TAG with I-SID 4242,
#             and a customer destination and source, with the payload "MACabre PBB probe".
#   receiver: a host that captures the frames and decodes the B-TAG and the I-TAG with its own parser, written
#             in the lab (it does not import MACabre). It checks both EtherTypes and the I-SID, and writes what
#             it decoded.
#
# What this lab shows: that the frames leave the attacker with the layout the module builds, with the chosen
# backbone VLAN and I-SID.
#
# What it does NOT show: whether a PBB edge maps the I-SID to a service or accepts it from this port. That
# depends on the edge's configuration and on its service instance checks. A Linux host is not a PBB edge.
#
# Exit codes:
#   1  the receiver decoded all three frames with B-VID 100 and I-SID 4242. This is the only outcome on this
#      topology. It is "not validated" for a real PBB edge.
#   2  the expected frames were not decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real PBB edge.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/pbb_encapsulation_abuse_lab.sh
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
B_VID=100
I_SID=4242
FRAME_COUNT=3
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

# The receiver decodes PBB frames from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import sys, time
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
LOG = []

def decode(raw):
    # Ethernet 14 + payload; B-TAG at 12, I-TAG at 16, I-SID at 19..21. 34 octets before the payload.
    if len(raw) != 51 or raw[12:14] != b"\x88\xa8" or raw[16:18] != b"\x88\xe7":
        return None
    vid = int.from_bytes(raw[14:16], "big") & 0x0FFF
    i_sid = int.from_bytes(raw[19:22], "big")
    return vid, i_sid

def handle(p):
    decoded = decode(bytes(p))
    if decoded is not None:
        vid, i_sid = decoded
        LOG.append(f"b_vid={vid} i_sid={i_sid}")

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("\n".join(LOG) + ("\n" if LOG else ""))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends ${FRAME_COUNT} PBB frames with B-VID ${B_VID} and I-SID ${I_SID}"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.pbb_encapsulation_abuse import PbbConfig, run_pbb_encapsulation
stats = run_pbb_encapsulation(
    PbbConfig(iface="a-att", b_vid='"$B_VID"', i_sid='"$I_SID"', source_mac="'"$ATTACKER_MAC"'",
              count='"$FRAME_COUNT"', interval=0.5),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  PBB frames sent: $SENT"
wait "$RX_PID" 2>/dev/null || true
echo

echo "Phase 2: what the receiver decoded, in arrival order"
if [[ -s "$WORK/rx-log" ]]; then
    sed 's/^/  /' "$WORK/rx-log"
else
    echo "  nothing decoded"
    tail -n 3 "$WORK/receiver.err" | sed 's/^/    /'
fi
echo

DECODED="$(grep -c "^b_vid=$B_VID i_sid=$I_SID$" "$WORK/rx-log" 2>/dev/null || echo 0)"

if [[ "$SENT" -lt 1 || "$DECODED" -lt "$FRAME_COUNT" ]]; then
    echo "Exchange: the receiver did not decode all ${FRAME_COUNT} frames with B-VID ${B_VID} and I-SID ${I_SID}. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded ${DECODED} PBB frame(s) with B-VID ${B_VID} and I-SID ${I_SID}, 51-octet frames. This shows the frames leave the attacker in the module's layout. No PBB edge was involved, so whether it maps the I-SID or accepts it from this port is not tested. Not validated for a real PBB edge."
exit 1
