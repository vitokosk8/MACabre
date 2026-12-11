#!/usr/bin/env bash
# PROFINET DCP Identify flooding lab (Linux only, needs root). Wire-format check of a DCP Identify request stream
# over a direct link. No PROFINET device and no DCP client are involved, so no device load is measured.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's DCP flood module. It sends 20 Identify requests (FrameID 0xFEFE, EtherType 0x8892) to the
#             DCP multicast address 01:0e:cf:00:00:00, with Xids 1 to 20, 50 ms apart.
#   receiver: a host that captures the frames and decodes the DCP header and the All selector block with its own
#             parser, written in the lab (it does not import MACabre). It checks the FrameID, the service ID and
#             type, the DCP data length and the selector block, and records each distinct Xid it decodes.
#
# What this lab shows: that the requests leave the attacker with the layout the module builds, with the expected
# number of distinct Xids.
#
# What it does NOT show: how a device or a DCP client reacts to the stream (response times, processing load,
# effect on cyclic traffic). Those need a real PROFINET segment and are the auditor's measurements. The All
# selector option and suboption and the request response delay are not verified against the standard, so the
# receiver checks only the parts the module marks as verified and the selector bytes it expects.
#
# Exit codes:
#   1  the receiver decoded all 20 requests with distinct Xids. This is the only outcome on this topology. It is
#      "not validated" for a real device or a real DCP client.
#   2  fewer requests were decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real segment with measurements.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/profinet_dcp_identify_flooding_lab.sh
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
REQUEST_COUNT=20
INTERVAL=0.05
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

# The receiver decodes DCP Identify requests from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import sys, time, struct
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
XIDS = set()

def handle(p):
    raw = bytes(p)
    # Ethernet 14 + FrameID 2 + DCP header 8 + selector block. FrameID 0xFEFE and EtherType 0x8892 are checked.
    if raw[12:14] != b"\x88\x92" or raw[14:16] != b"\xfe\xfe":
        return
    service_id, service_type = raw[16], raw[17]
    xid = struct.unpack_from(">I", raw, 18)[0]
    data_len = struct.unpack_from(">H", raw, 24)[0]
    if service_id != 0x05 or service_type != 0x00 or data_len != len(raw) - 26:
        return
    # The All selector block: option 0xFF, suboption 0xFF, length 2 (BlockInfo only). Codes not verified.
    if raw[26:30] != b"\xff\xff\x00\x02":
        return
    XIDS.add(xid)

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("\n".join(f"xid={x}" for x in sorted(XIDS)) + ("\n" if XIDS else ""))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends ${REQUEST_COUNT} DCP Identify requests, ${INTERVAL}s apart"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.profinet_dcp_identify_flooding import DcpFloodConfig, run_profinet_dcp_flood
stats = run_profinet_dcp_flood(
    DcpFloodConfig(iface="a-att", source_mac="'"$ATTACKER_MAC"'", xid_start=1,
                   count='"$REQUEST_COUNT"', interval='"$INTERVAL"'),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  DCP Identify requests sent: $SENT"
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

DECODED="$(grep -c '^xid=' "$WORK/rx-log" 2>/dev/null || echo 0)"

if [[ "$SENT" -lt 1 || "$DECODED" -lt "$REQUEST_COUNT" ]]; then
    echo "Exchange: the receiver did not decode all ${REQUEST_COUNT} requests with distinct Xids. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded ${DECODED} distinct DCP Identify request(s) in the module's layout. This shows the stream leaves the attacker as built. No device or DCP client was involved, so device response times and cyclic traffic were not measured. Not validated for a real PROFINET segment."
exit 1
