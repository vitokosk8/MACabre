#!/usr/bin/env bash
# HSR / PRP redundancy abuse lab (Linux only, needs root). Wire-format check of forged HSR-tagged and PRP-trailered
# frames over a direct link. No HSR or PRP node, no ring and no LAN pair are involved.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's redundancy module. Phase 1 sends three HSR-tagged frames (EtherType 0x892F) with path 0 and
#             sequence numbers 100, 101, 102. Phase 2 sends three PRP-trailered frames with LAN identifier 0xA and
#             sequence numbers 200, 201, 202. Both phases claim the node MAC 02:00:00:00:00:d0.
#   receiver: a host that captures the frames and decodes the HSR tag or the PRP trailer with its own parser,
#             written in the lab (it does not import MACabre). It checks the EtherType or the trailer suffix,
#             the sequence number and the path or LAN identifier, and records each decoded frame.
#
# What this lab shows: that the frames leave the attacker with the layout the module builds, claiming the chosen
# node MAC, sequence numbers and path or LAN identifier.
#
# What it does NOT show: whether a receiver discards the claimed node's real frames as duplicates. That needs a
# real HSR ring or PRP LAN pair. The PRP suffix (0x88FB), the LAN identifier values and the LSDU size definition are
# not verified against the standard text, so the receiver checks only the bytes the module writes and marks that.
#
# Exit codes:
#   1  the receiver decoded all six frames with the chosen scheme, claimed MAC, sequence numbers and identifiers.
#      This is the only outcome on this topology. It is "not validated" for a real redundant network.
#   2  fewer frames were decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real redundant network.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/hsr_prp_redundancy_abuse_lab.sh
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
CLAIMED_MAC="02:00:00:00:00:d0"
HSR_FIRST_SEQ=100
PRP_FIRST_SEQ=200
FRAME_COUNT=3
INTERVAL=0.3
RUN_SECONDS=10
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

# The receiver decodes HSR tags and PRP trailers from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import sys, time, struct
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
LOG = {}

def handle(p):
    raw = bytes(p)
    if len(raw) < 20:
        return
    src = ":".join(f"{b:02x}" for b in raw[6:12])
    if raw[12:14] == b"\x89\x2f":
        # HSR tag: path and LSDU size (2), sequence number (2), encapsulated EtherType (2). 0x892F checked.
        path_and_size, seq, encap = struct.unpack_from(">HHH", raw, 14)
        LOG[("hsr", seq)] = f"scheme=hsr src={src} seq={seq} id=0x{path_and_size >> 12:x} encap=0x{encap:04x}"
        return
    # PRP trailer: the last 6 octets are sequence number (2), LAN identifier and LSDU size (2), suffix (2).
    # The suffix 0x88FB is NOT verified against the standard text.
    seq, lan_size, suffix = struct.unpack_from(">HHH", raw, len(raw) - 6)
    if suffix == 0x88FB:
        LOG[("prp", seq)] = f"scheme=prp src={src} seq={seq} id=0x{lan_size >> 12:x}"

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("".join(LOG[k] + "\n" for k in sorted(LOG)))
EOF

echo "Phase 0: receiver captures for ${RUN_SECONDS}s"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading, sys
from macabre.attacks.hsr_prp_redundancy_abuse import RedundancyConfig, run_redundancy_abuse
scheme, first_seq = sys.argv[1], int(sys.argv[2])
stats = run_redundancy_abuse(
    RedundancyConfig(iface="a-att", scheme=scheme, source_mac="'"$CLAIMED_MAC"'", path=0, lan_id=0xA,
                     sequence_start=first_seq, sequence_mode="advance", count='"$FRAME_COUNT"',
                     interval='"$INTERVAL"'),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
echo "Phase 1: attacker sends ${FRAME_COUNT} HSR-tagged frames claiming ${CLAIMED_MAC}"
SENT_HSR="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" hsr "$HSR_FIRST_SEQ" 2>"$WORK/attacker.err" || echo 0)"
echo "  HSR frames sent: $SENT_HSR"
echo "Phase 2: attacker sends ${FRAME_COUNT} PRP-trailered frames claiming ${CLAIMED_MAC}"
SENT_PRP="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" prp "$PRP_FIRST_SEQ" 2>>"$WORK/attacker.err" || echo 0)"
echo "  PRP frames sent: $SENT_PRP"
wait "$RX_PID" 2>/dev/null || true
echo

echo "Phase 3: what the receiver decoded"
if [[ -s "$WORK/rx-log" ]]; then
    sed 's/^/  /' "$WORK/rx-log"
else
    echo "  nothing decoded"
    tail -n 3 "$WORK/receiver.err" | sed 's/^/    /'
fi
echo

DECODED=0
for i in $(seq 0 $((FRAME_COUNT - 1))); do
    hsr_line="scheme=hsr src=$CLAIMED_MAC seq=$((HSR_FIRST_SEQ + i)) id=0x0 encap=0x0800"
    prp_line="scheme=prp src=$CLAIMED_MAC seq=$((PRP_FIRST_SEQ + i)) id=0xa"
    grep -qFx "$hsr_line" "$WORK/rx-log" 2>/dev/null && DECODED=$((DECODED + 1)) || true
    grep -qFx "$prp_line" "$WORK/rx-log" 2>/dev/null && DECODED=$((DECODED + 1)) || true
done

if [[ "$SENT_HSR" -lt 1 || "$SENT_PRP" -lt 1 || "$DECODED" -lt $((2 * FRAME_COUNT)) ]]; then
    echo "Exchange: the receiver did not decode all $((2 * FRAME_COUNT)) frames with the chosen scheme, claimed MAC, sequence numbers and identifiers. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded ${DECODED} forged frame(s), HSR-tagged and PRP-trailered, claiming ${CLAIMED_MAC} with the chosen sequence numbers. This shows the frames leave the attacker as built. No redundant network was involved, so whether a receiver discards the claimed node's real traffic is not tested. Not validated for a real HSR ring or PRP LAN pair."
exit 1
