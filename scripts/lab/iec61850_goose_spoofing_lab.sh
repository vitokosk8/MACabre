#!/usr/bin/env bash
# IEC 61850 GOOSE spoofing lab (Linux only, needs root). Wire-format check of forged GOOSE frames (spoof mode) over
# a direct link. No IED, no subscriber and no breaker are involved.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's GOOSE module in spoof mode. It sends three GOOSE frames (EtherType 0x88B8) to the
#             multicast 01:0c:cd:01:00:01, claiming the gocbRef "MACabre/LLN0$GO$gcb01", with stNum 5, 6 and 7,
#             sqNum 0 and the boolean value TRUE, 0.5 s apart.
#   receiver: a host that captures the frames and decodes the GOOSE header and the goosePDU with its own parser,
#             written in the lab (it does not import MACabre). It checks the EtherType, the header fields, the
#             goosePDU and the fields it needs, and records each decoded state.
#
# What this lab shows: that the frames leave the attacker with the layout the module builds, carrying the chosen
# gocbRef, status numbers and value.
#
# What it does NOT show: whether a subscriber accepts the frames or acts on them. That needs a real IED or a
# subscriber in a lab bus, with the primary equipment disconnected. The goosePDU tag, the integer encoding and the
# Length field's start point are not verified against the standard, so the receiver checks only the bytes the
# module writes and marks that as not verified.
#
# Exit codes:
#   1  the receiver decoded all three frames with the chosen gocbRef, stNum, sqNum and value. This is the only
#      outcome on this topology. It is "not validated" for a real subscriber.
#   2  fewer frames were decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real subscriber.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/iec61850_goose_spoofing_lab.sh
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
GOCB_REF="MACabre/LLN0\$GO\$gcb01"
FIRST_ST_NUM=5
FRAME_COUNT=3
INTERVAL=0.5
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

# The receiver decodes GOOSE frames from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import sys, time, struct
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
LOG = {}

def tlvs(data):
    # BER tag, length (short or long form), value. The lab's own reader.
    items, i = [], 0
    while i < len(data):
        tag, first = data[i], data[i + 1]
        if first & 0x80:
            n = first & 0x7F
            length = int.from_bytes(data[i + 2:i + 2 + n], "big")
            start = i + 2 + n
        else:
            length, start = first, i + 2
        items.append((tag, data[start:start + length]))
        i = start + length
    return items

def handle(p):
    raw = bytes(p)
    # Ethernet 14, then the GOOSE header (8) and the goosePDU. EtherType 0x88B8 is checked.
    if raw[12:14] != b"\x88\xb8" or len(raw) < 22:
        return
    appid, length, res1, res2 = struct.unpack_from(">HHHH", raw, 14)
    if length < 8 or len(raw) < 14 + length or res1 != 0 or res2 != 0:
        return
    apdu = raw[22:14 + length]
    if not apdu or apdu[0] != 0x61:  # goosePDU tag, NOT verified (the sources disagree: 0x61 vs 0x81)
        return
    _tag, body = tlvs(apdu)[0]
    fields = dict(tlvs(body))
    gocb = fields.get(0x80, b"").decode(errors="replace")
    st_num = int.from_bytes(fields.get(0x85, b""), "big")
    sq_num = int.from_bytes(fields.get(0x86, b""), "big")
    simulation = fields.get(0x87, b"\x00") != b"\x00"
    all_data = dict(tlvs(fields.get(0xAB, b"")))
    value = all_data.get(0x83, b"\x00") != b"\x00"
    LOG[st_num] = (f"appid=0x{appid:04x} gocb={gocb} stnum={st_num} sqnum={sq_num} "
                   f"value={int(value)} simulation={int(simulation)}")

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("".join(LOG[k] + "\n" for k in sorted(LOG)))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends ${FRAME_COUNT} GOOSE frames in spoof mode"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.iec61850_goose_spoofing import GooseConfig, run_goose
stats = run_goose(
    GooseConfig(iface="a-att", mode="spoof", gocb_ref="'"$GOCB_REF"'", st_num='"$FIRST_ST_NUM"',
                sq_num=0, value=True, source_mac="'"$ATTACKER_MAC"'",
                count='"$FRAME_COUNT"', interval='"$INTERVAL"'),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  GOOSE frames sent: $SENT"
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
for i in $(seq 0 $((FRAME_COUNT - 1))); do
    st=$((FIRST_ST_NUM + i))
    line="appid=0x0001 gocb=$GOCB_REF stnum=$st sqnum=0 value=1 simulation=0"
    if grep -qFx "$line" "$WORK/rx-log" 2>/dev/null; then
        DECODED=$((DECODED + 1))
    fi
done

if [[ "$SENT" -lt 1 || "$DECODED" -lt "$FRAME_COUNT" ]]; then
    echo "Exchange: the receiver did not decode all ${FRAME_COUNT} frames with the chosen gocbRef, stNum, sqNum and value. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded ${DECODED} GOOSE frame(s) claiming gocbRef ${GOCB_REF} with stNum ${FIRST_ST_NUM} to $((FIRST_ST_NUM + FRAME_COUNT - 1)) and value TRUE. This shows the frames leave the attacker as built. No subscriber or IED was involved, so whether one accepts or acts on them is not tested. Not validated for a real IEC 61850 subscriber."
exit 1
