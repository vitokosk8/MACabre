#!/usr/bin/env bash
# MACsec replay / PN abuse lab (Linux only, needs root). Wire-format check of frames with a chosen packet
# number pattern over a direct link. No MACsec peer and no key are involved.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's MACsec replay module. It sends three frames with EtherType 0x88E5 and the
#             "rewind" pattern from packet number 10: PN 10, then 9, then 8. The SCI is the attacker's
#             MAC on port 1, association 0, with the E and C bits set. Payload and ICV are placeholders.
#   receiver: a host that captures the frames and decodes the SecTAG with its own parser, written in the
#             lab (it does not import MACabre). It checks the EtherType, the frame length, the SC bit and
#             the PN, and writes the packet numbers in the order they arrive.
#
# What this lab shows: that the frames leave the attacker in the SecTAG layout the module builds, with
# the packet numbers in the pattern order.
#
# What it does NOT show: how a MACsec receiver handles a repeated or old PN. A real receiver checks the
# ICV before the replay window, so a frame without a valid ICV is discarded earlier. A Linux host with no
# MACsec does not run either check. The replay window and the receiver's counters are not tested here.
#
# Exit codes:
#   1  the receiver decoded the three frames with packet numbers 10, 9, 8 in that order. This is the only
#      outcome on this topology. It is "not validated" for a real MACsec receiver.
#   2  the expected frames were not decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real MACsec receiver.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/macsec_replay_pn_abuse_lab.sh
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
PATTERN="rewind"
START_PN=10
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

# The receiver decodes MACsec frames from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import sys, time
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
LOG = []

def decode(raw):
    # Ethernet 14 + SecTAG 14 + payload 17 + ICV 16 = 61 octets for the module's frames.
    if len(raw) != 61 or raw[12:14] != b"\x88\xe5":
        return None
    tag = raw[14:28]
    if tag[0] & 0x80 or not tag[0] & 0x20 or tag[1] != 0:
        return None
    pn = int.from_bytes(tag[2:6], "big")
    if pn == 0:
        return None
    return pn

def handle(p):
    pn = decode(bytes(p))
    if pn is not None:
        LOG.append(f"pn={pn}")

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("\n".join(LOG) + ("\n" if LOG else ""))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends ${FRAME_COUNT} frames with the ${PATTERN} pattern from PN ${START_PN}"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.macsec_replay_pn_abuse import PnConfig, run_macsec_pn
stats = run_macsec_pn(
    PnConfig(iface="a-att", pattern="'"$PATTERN"'", start_pn='"$START_PN"', count='"$FRAME_COUNT"',
             source_mac="'"$ATTACKER_MAC"'", interval=0.5),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  MACsec frames sent: $SENT"
wait "$RX_PID" 2>/dev/null || true
echo

echo "Phase 2: packet numbers the receiver decoded, in arrival order"
if [[ -s "$WORK/rx-log" ]]; then
    sed 's/^/  /' "$WORK/rx-log"
else
    echo "  nothing decoded"
    tail -n 3 "$WORK/receiver.err" | sed 's/^/    /'
fi
echo

EXPECTED="$(printf 'pn=%s\n' 10 9 8)"
DECODED_SEQUENCE="$(cat "$WORK/rx-log" 2>/dev/null || true)"

if [[ "$SENT" -lt 1 || "$DECODED_SEQUENCE" != "$EXPECTED" ]]; then
    echo "Exchange: the receiver did not decode the expected sequence 10, 9, 8. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded the three frames with packet numbers 10, 9, 8 in that order, 61-octet frames. This shows the frames leave the attacker with the module's SecTAG layout and the chosen pattern. No MACsec receiver was involved, so the replay check and the integrity check are not tested. Not validated for a real MACsec receiver."
exit 1
