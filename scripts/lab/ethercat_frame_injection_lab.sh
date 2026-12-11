#!/usr/bin/env bash
# EtherCAT frame injection lab (Linux only, needs root). Wire-format check of forged EtherCAT LWR command frames
# over a direct link. No EtherCAT slave, no master and no machine are involved.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's EtherCAT module. It sends three LWR frames (EtherType 0x88A4) to the logical address
#             0x00010000, with the data 01 02 03 04 and datagram indexes 1, 2 and 3, 0.5 s apart.
#   receiver: a host that captures the frames and decodes the frame header and the datagram with its own parser,
#             written in the lab (it does not import MACabre). It checks the EtherType, the header type, the
#             length field, the command, the logical address, the LRCM flags and the data, and records each
#             distinct index it decodes.
#
# What this lab shows: that the frames leave the attacker with the layout the module builds, carrying the chosen
# command, address and data.
#
# What it does NOT show: whether a slave acts on the frame. That needs a real EtherCAT segment and a slave that
# you are authorized to test. The byte order of the address and the length, and the WKC behaviour, are not
# verified against the standard, so the receiver checks the bytes the module writes and marks that as not
# verified.
#
# Exit codes:
#   1  the receiver decoded all three frames with the chosen command, address and data. This is the only outcome
#      on this topology. It is "not validated" for a real slave.
#   2  fewer frames were decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real segment with a slave.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/ethercat_frame_injection_lab.sh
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
FRAME_COUNT=3
INTERVAL=0.5
LOGICAL_ADDRESS="0x00010000"
DATA_HEX="01020304"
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

# The receiver decodes EtherCAT command frames from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import sys, time, struct
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
LOG = {}

def handle(p):
    raw = bytes(p)
    # Ethernet 14, then the EtherCAT header (2) and the datagram. EtherType 0x88A4 is checked.
    if raw[12:14] != b"\x88\xa4" or len(raw) < 16:
        return
    header = struct.unpack_from("<H", raw, 14)[0]
    length, frame_type = header & 0x07FF, header >> 12
    if frame_type != 1 or len(raw) < 16 + length:
        return
    dg = raw[16:16 + length]
    command, index = dg[0], dg[1]
    address = struct.unpack_from("<I", dg, 2)[0]  # byte order NOT verified; the module writes little-endian
    lrcm = struct.unpack_from("<H", dg, 6)[0]
    data_len, more, circulate = lrcm & 0x07FF, (lrcm >> 15) & 1, (lrcm >> 14) & 1
    if length != 10 + data_len + 2 or more or circulate:
        return
    data = dg[10:10 + data_len]
    LOG[index] = f"cmd={command} index={index} addr=0x{address:08x} data={data.hex()}"

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("".join(LOG[i] + "\n" for i in sorted(LOG)))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends ${FRAME_COUNT} EtherCAT LWR frames to ${LOGICAL_ADDRESS}"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.ethercat_frame_injection import EthercatConfig, run_ethercat_injection
stats = run_ethercat_injection(
    EthercatConfig(iface="a-att", command="LWR", index=1, address='"$LOGICAL_ADDRESS"',
                   data=bytes.fromhex("'"$DATA_HEX"'"), source_mac="'"$ATTACKER_MAC"'",
                   count='"$FRAME_COUNT"', interval='"$INTERVAL"'),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  EtherCAT frames sent: $SENT"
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

EXPECTED="cmd=11 index=%d addr=$LOGICAL_ADDRESS data=$DATA_HEX"
DECODED=0
for i in $(seq 1 "$FRAME_COUNT"); do
    line="$(printf "$EXPECTED" "$i")"
    if grep -qFx "$line" "$WORK/rx-log" 2>/dev/null; then
        DECODED=$((DECODED + 1))
    fi
done

if [[ "$SENT" -lt 1 || "$DECODED" -lt "$FRAME_COUNT" ]]; then
    echo "Exchange: the receiver did not decode all ${FRAME_COUNT} frames with the chosen command, address and data. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded ${DECODED} LWR frame(s) to ${LOGICAL_ADDRESS} carrying ${DATA_HEX}. This shows the frames leave the attacker as built. No slave or master was involved, so whether a slave acts on them is not tested. Not validated for a real EtherCAT segment."
exit 1
