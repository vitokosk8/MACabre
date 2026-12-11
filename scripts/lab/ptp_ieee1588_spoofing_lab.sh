#!/usr/bin/env bash
# PTP / IEEE 1588 spoofing lab (Linux only, needs root). Wire-format check of forged two-step Sync and Follow_Up
# messages over a direct link. No PTP master, no client and no clock are involved.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's PTP module. It sends three two-step exchanges (EtherType 0x88F7, multicast
#             01:1b:19:00:00:00) with sequenceId 0, 1 and 2. Each exchange is a Sync with a zero origin timestamp
#             and a Follow_Up whose precise origin timestamp is the fixed time base 1700000000 s plus a 5 s offset.
#   receiver: a host that captures the frames and decodes the common header and the body with its own parser,
#             written in the lab (it does not import MACabre). It checks the EtherType, the version, the message
#             length, the message types, the TWO_STEP flag, the sequence numbers and the Follow_Up timestamp.
#
# What this lab shows: that the messages leave the attacker with the layout the module builds, carrying the
# claimed time and the sequence numbers.
#
# What it does NOT show: whether a client moves its clock or raises an alarm. That needs a real PTP segment and a
# client that you are authorized to test. The timestamp layout, the source port identity size, the control field
# values and transportSpecific are not verified against the standard text, so the receiver checks only the bytes
# the module writes and marks that as not verified.
#
# Exit codes:
#   1  the receiver decoded all three Sync and Follow_Up pairs with the chosen sequence numbers and the shifted
#      time. This is the only outcome on this topology. It is "not validated" for a real client.
#   2  fewer messages were decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real PTP client.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/ptp_ieee1588_spoofing_lab.sh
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
BASE_NS=1700000000000000000
OFFSET_NS=5000000000
PRECISE_NS=$((BASE_NS + OFFSET_NS))
EXCHANGE_COUNT=3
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

# The receiver decodes PTP messages from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import sys, time, struct
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
LOG = {}

def handle(p):
    raw = bytes(p)
    # Ethernet 14, then the 34-octet common header, then the body. EtherType 0x88F7 is checked.
    if raw[12:14] != b"\x88\xf7" or len(raw) < 14 + 34:
        return
    h = raw[14:]
    msg_type = h[0] & 0x0F
    version = h[1]
    length = struct.unpack_from(">H", h, 2)[0]
    if version != 2 or length > len(h) or length < 34:
        return
    two_step = (h[6] & 0x02) != 0
    seq = struct.unpack_from(">H", h, 30)[0]
    body = h[34:length]
    if msg_type == 0x0 and len(body) == 10:
        LOG[("sync", seq)] = f"msg=sync seq={seq} twostep={int(two_step)}"
    elif msg_type == 0x8 and len(body) == 10:
        seconds = int.from_bytes(body[:6], "big")
        nanoseconds = struct.unpack_from(">I", body, 6)[0]
        precise = seconds * 1_000_000_000 + nanoseconds
        LOG[("follow_up", seq)] = f"msg=follow_up seq={seq} precise={precise}"

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("".join(LOG[k] + "\n" for k in sorted(LOG, key=lambda k: (k[1], k[0]))))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends ${EXCHANGE_COUNT} two-step exchanges"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.ptp_ieee1588_spoofing import PtpConfig, run_ptp_spoofing
stats = run_ptp_spoofing(
    PtpConfig(iface="a-att", source_mac="'"$ATTACKER_MAC"'", offset_ns='"$OFFSET_NS"',
              base_time_ns='"$BASE_NS"', sequence_start=0, count='"$EXCHANGE_COUNT"', interval='"$INTERVAL"'),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  PTP messages sent: $SENT"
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

DECODED=0
for i in $(seq 0 $((EXCHANGE_COUNT - 1))); do
    sync_line="msg=sync seq=$i twostep=1"
    follow_line="msg=follow_up seq=$i precise=$PRECISE_NS"
    grep -qFx "$sync_line" "$WORK/rx-log" 2>/dev/null && DECODED=$((DECODED + 1)) || true
    grep -qFx "$follow_line" "$WORK/rx-log" 2>/dev/null && DECODED=$((DECODED + 1)) || true
done

if [[ "$SENT" -lt 1 || "$DECODED" -lt $((2 * EXCHANGE_COUNT)) ]]; then
    echo "Exchange: the receiver did not decode all $((2 * EXCHANGE_COUNT)) messages with the chosen sequence numbers and time. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded ${DECODED} PTP message(s): ${EXCHANGE_COUNT} two-step Sync messages and ${EXCHANGE_COUNT} Follow_Up messages carrying ${PRECISE_NS} ns. This shows the messages leave the attacker as built. No client or master was involved, so whether a clock moves is not tested. Not validated for a real PTP client."
exit 1
