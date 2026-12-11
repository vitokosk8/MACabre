#!/usr/bin/env bash
# PROFINET DCP spoofing lab (Linux only, needs root). Wire-format check of DCP Identify responses over a direct
# link. No PROFINET device, no DCP client and no controller are involved.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's DCP module. It sends three Identify responses (FrameID 0xFEFF, EtherType 0x8892) that
#             claim the station name "MACabre-device", device ID 0x0301, vendor ID 0x002A and IP 192.0.2.50.
#   receiver: a host that captures the frames and decodes the DCP header and the blocks with its own parser,
#             written in the lab (it does not import MACabre). It checks the FrameID, the service ID and type,
#             the DCP data length, and the device ID and station name blocks, and writes what it decoded.
#
# What this lab shows: that the responses leave the attacker with the layout the module builds, claiming the
# chosen identity.
#
# What it does NOT show: whether a DCP client records the identity or configures the device it names. That
# depends on the client. Some option and suboption codes and the response delay are not verified against the
# standard, so the receiver checks only the codes the module marks as verified.
#
# Exit codes:
#   1  the receiver decoded all three responses with the chosen device ID and station name. This is the only
#      outcome on this topology. It is "not validated" for a real DCP client or device.
#   2  the expected responses were not decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real DCP client.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/profinet_dcp_spoofing_lab.sh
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
STATION_NAME="MACabre-device"
DEVICE_ID="0x0301"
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

# The receiver decodes DCP responses from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import sys, time, struct
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
LOG = []

def blocks(data):
    # Each block: option, suboption, length (BlockInfo plus value), BlockInfo (2), value; odd values padded.
    out_blocks, i = {}, 0
    while i + 4 <= len(data):
        option, suboption, length = data[i], data[i + 1], struct.unpack_from(">H", data, i + 2)[0]
        value = data[i + 6 : i + 2 + length + 2]
        out_blocks[(option, suboption)] = value
        i += 4 + length + (length % 2)
    return out_blocks

def handle(p):
    raw = bytes(p)
    # Ethernet 14 + FrameID 2 + DCP header 8 + blocks. FrameID 0xFEFF and EtherType 0x8892 are checked.
    if raw[12:14] != b"\x88\x92" or raw[14:16] != b"\xfe\xff":
        return
    service_id, service_type = raw[16], raw[17]
    data_len = struct.unpack_from(">H", raw, 24)[0]
    if service_id != 0x05 or service_type != 0x01 or data_len != len(raw) - 26:
        return
    found = blocks(raw[26:])
    device = found.get((0x02, 0x03))
    name = found.get((0x02, 0x02))
    if device is None or name is None:
        return
    device_id = int.from_bytes(device[2:4], "big")
    LOG.append(f"device_id=0x{device_id:04x} name={name.decode(errors='replace')}")

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("\n".join(LOG) + ("\n" if LOG else ""))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends ${FRAME_COUNT} DCP Identify responses claiming ${STATION_NAME}"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.profinet_dcp_spoofing import DcpConfig, run_profinet_dcp
stats = run_profinet_dcp(
    DcpConfig(iface="a-att", station_name="'"$STATION_NAME"'", device_id='"$DEVICE_ID"',
              source_mac="'"$ATTACKER_MAC"'", count='"$FRAME_COUNT"', interval=0.5),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  DCP responses sent: $SENT"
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

EXPECTED="device_id=0x0301 name=$STATION_NAME"
DECODED="$(grep -cFx "$EXPECTED" "$WORK/rx-log" 2>/dev/null || echo 0)"

if [[ "$SENT" -lt 1 || "$DECODED" -lt "$FRAME_COUNT" ]]; then
    echo "Exchange: the receiver did not decode all ${FRAME_COUNT} responses with the chosen identity. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded ${DECODED} DCP Identify response(s) claiming device ID ${DEVICE_ID} and station name ${STATION_NAME}. This shows the responses leave the attacker in the module's layout. No DCP client or device was involved, so whether a client records or configures the named device is not tested. Not validated for a real DCP client or device."
exit 1
