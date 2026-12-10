#!/usr/bin/env bash
# UDLD spoofing lab (Linux only, needs root). Wire-format check of Flush messages over a direct link.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's UDLD module. It sends Flush messages claiming the neighbour's Device-ID,
#             Port-ID and a message interval.
#   receiver: a host that captures the frames and decodes them with its own parser, written in the
#             lab (it does not import MACabre). It checks the destination, the LLC/SNAP header, the
#             PDU version and opcode, the checksum, and the three TLVs, and writes what it decoded.
#
# What this lab shows: that the Flush messages leave the attacker with the RFC 5171 layout, and
# that the receiver decodes the identity the operator chose.
#
# What it does NOT show: any switch behaviour. A switch that runs UDLD decides what to do with a
# Flush message in its own control plane, and whether the port goes down depends on its UDLD mode
# (normal or aggressive) and its state. A Linux host does not run UDLD. Probe and Echo messages
# are not implemented, so keeping a broken link up is not tested here.
#
# Exit codes:
#   1  the receiver decoded at least one valid Flush message claiming the chosen identity. This is
#      the only outcome on this topology. It is "not validated" for a real switch.
#   2  no valid Flush message was decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real switch.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/udld_spoofing_lab.sh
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
DEVICE_ID="switch-neighbour"
PORT_ID="Gi1/0/24"
MESSAGE_INTERVAL=15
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

# The receiver decodes UDLD Flush frames from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import struct, sys, time
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
DST = bytes.fromhex("01000ccccccc")
LOG = []

def checksum_ok(pdu):
    total = 0
    for i in range(0, len(pdu) - 1, 2):
        total += (pdu[i] << 8) | pdu[i + 1]
    if len(pdu) % 2:
        total += pdu[-1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ((~total) & 0xFFFF) == 0

def decode(raw):
    if len(raw) < 22 or raw[0:6] != DST:
        return None
    if raw[14:17] != b"\xaa\xaa\x03" or raw[17:20] != b"\x00\x00\x0c" or raw[20:22] != b"\x01\x11":
        return None
    pdu = raw[22:]
    if pdu[0] != 0x23 or pdu[1] != 0x00 or not checksum_ok(pdu):
        return None
    tlvs, offset = {}, 4
    while offset + 4 <= len(pdu):
        t, length = struct.unpack_from(">HH", pdu, offset)
        if length < 4 or offset + length > len(pdu):
            return None
        tlvs[t] = pdu[offset + 4:offset + length]
        offset += length
    if offset != len(pdu) or set(tlvs) != {1, 2, 4}:
        return None
    return (tlvs[1].decode("ascii", "replace"), tlvs[2].decode("ascii", "replace"), tlvs[4][0])

def handle(p):
    decoded = decode(bytes(p))
    if decoded is not None:
        LOG.append(f"device={decoded[0]} port={decoded[1]} interval={decoded[2]}")

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("\n".join(LOG) + ("\n" if LOG else ""))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends Flush messages"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.udld_spoofing import UdldFlushConfig, run_udld_flush
stats = run_udld_flush(
    UdldFlushConfig(iface="a-att", device_id="'"$DEVICE_ID"'", port_id="'"$PORT_ID"'",
                    message_interval='"$MESSAGE_INTERVAL"', source_mac="'"$ATTACKER_MAC"'",
                    count=3, interval=0.5),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  Flush messages sent: $SENT"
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

EXPECTED="device=$DEVICE_ID port=$PORT_ID interval=$MESSAGE_INTERVAL"
DECODED="$(grep -cFx "$EXPECTED" "$WORK/rx-log" 2>/dev/null || echo 0)"

if [[ "$SENT" -lt 1 || "$DECODED" -lt 1 ]]; then
    echo "Exchange: no valid Flush message with the chosen identity was decoded. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded $DECODED valid Flush message(s) claiming $DEVICE_ID / $PORT_ID with interval $MESSAGE_INTERVAL. This shows the frames leave the attacker in the RFC 5171 layout. No switch was involved, so whether a switch shuts the port down is not tested. Not validated for a real switch."
exit 1
