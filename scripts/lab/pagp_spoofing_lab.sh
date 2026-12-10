#!/usr/bin/env bash
# PAgP spoofing lab (Linux only, needs root). Wire-format check of spoofed info PDUs over a direct link.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's PAgP module. It sends info PDUs presenting device 02:00:00:00:00:d1, port
#             ifindex 10 and group ifindex 20.
#   receiver: a host that captures the frames and decodes them with its own parser, written in the
#             lab (it does not import MACabre). It checks the destination, LLC, SNAP OUI and protocol,
#             the PDU length, the presented device, port and group fields, the flags and the TLV
#             count, and writes what it decoded.
#
# What this lab shows: that the PAgP info PDUs leave the attacker with the layout the Wireshark
# dissector reads, and that the receiver decodes the identity the operator chose.
#
# What it does NOT show: any switch behaviour. A switch running PAgP decides in its own state machine
# whether to add the port to a channel with the presented identity, or to flap it. A Linux host does
# not run PAgP. The version octet, learn capability and port priority are module choices that the
# source did not give, so a real switch may reject the PDUs for those values.
#
# Exit codes:
#   1  the receiver decoded at least one valid info PDU presenting the chosen device, port and group.
#      This is the only outcome on this topology. It is "not validated" for a real switch.
#   2  no valid PDU was decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real switch.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/pagp_spoofing_lab.sh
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
ATTACKER_MAC="02:00:00:00:00:d0"
RECEIVER_MAC="02:00:00:00:00:d2"
IMPERSONATED_MAC="02:00:00:00:00:d1"
IMPERSONATED_IFINDEX=10
GROUP_IFINDEX=20
FLAGS=6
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

# The receiver decodes PAgP info PDUs from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import struct, sys, time
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
DST = bytes.fromhex("01000ccccccc")
LOG = []

def decode(raw):
    if len(raw) < 68 or raw[0:6] != DST:
        return None
    if raw[14:17] != b"\xaa\xaa\x03" or raw[17:20] != b"\x00\x00\x0c" or raw[20:22] != b"\x01\x04":
        return None
    pdu = raw[22:]
    if len(pdu) != 46:
        return None
    version, flags = pdu[0], pdu[1]
    device = pdu[2:8].hex(":")
    ifindex = struct.unpack_from(">I", pdu, 10)[0]
    group_ifindex = struct.unpack_from(">I", pdu, 18)[0]
    partner_count = struct.unpack_from(">H", pdu, 42)[0]
    tlvs = struct.unpack_from(">H", pdu, 44)[0]
    return version, flags, device, ifindex, group_ifindex, partner_count, tlvs

def handle(p):
    decoded = decode(bytes(p))
    if decoded is not None:
        version, flags, device, ifindex, group_ifindex, partner_count, tlvs = decoded
        LOG.append(f"device={device} ifindex={ifindex} group={group_ifindex} flags={flags} "
                   f"partner_count={partner_count} tlvs={tlvs}")

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("\n".join(LOG) + ("\n" if LOG else ""))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends PAgP info PDUs"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.pagp_spoofing import PagpSpoofConfig, run_pagp_spoofing
stats = run_pagp_spoofing(
    PagpSpoofConfig(iface="a-att", impersonated_mac="'"$IMPERSONATED_MAC"'",
                    impersonated_ifindex='"$IMPERSONATED_IFINDEX"', group_ifindex='"$GROUP_IFINDEX"',
                    flags='"$FLAGS"', source_mac="'"$ATTACKER_MAC"'", count=3, interval=0.5),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  info PDUs sent: $SENT"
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

EXPECTED="device=$IMPERSONATED_MAC ifindex=$IMPERSONATED_IFINDEX group=$GROUP_IFINDEX flags=$FLAGS partner_count=1 tlvs=0"
DECODED="$(grep -cFx "$EXPECTED" "$WORK/rx-log" 2>/dev/null || echo 0)"

if [[ "$SENT" -lt 1 || "$DECODED" -lt 1 ]]; then
    echo "Exchange: no valid info PDU presenting the chosen identity was decoded. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded $DECODED valid PAgP info PDU(s) presenting $IMPERSONATED_MAC, port $IMPERSONATED_IFINDEX, group $GROUP_IFINDEX. This shows the PDUs leave the attacker with the expected layout. No switch was involved, so whether a switch adds the port to a channel is not tested. Not validated for a real switch."
exit 1
