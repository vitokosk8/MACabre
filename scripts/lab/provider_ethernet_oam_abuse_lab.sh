#!/usr/bin/env bash
# Provider Ethernet OAM abuse lab (Linux only, needs root). Wire-format check of forged CFM loopback messages (LBM,
# opcode 3, EtherType 0x8902) over a direct link. No provider network, no MEP and no linktrace path is involved.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's provider OAM module. It sends three LBM frames from the claimed origin MEP MAC
#             02:00:00:00:00:c0, to the target 02:00:00:00:00:c1, at maintenance level 4, with transaction
#             identifiers 1, 2 and 3.
#   receiver: a host that captures the frames and decodes the CFM header (level, version, opcode, first TLV offset),
#             the transaction identifier and the MAC addresses with its own parser, written in the lab (it does not
#             import MACabre).
#
# What this lab shows: that the frames leave the attacker with the layout the module builds, claiming the chosen
# level, origin MAC and transaction identifiers.
#
# What it does NOT show: whether a provider MEP answers a forged LBM from a customer port, or whether a provider
# network relays a forged linktrace. That needs a real provider service you are authorized to test. The first TLV
# offset (4 for LBM), the LTM flags and the linktrace multicast address are not verified against the sources used,
# so the receiver checks only the bytes the module writes and marks that as not verified.
#
# Exit codes:
#   1  the receiver decoded all three LBM frames with the chosen level, origin MAC, target and transaction identifiers.
#      This is the only outcome on this topology. It is "not validated" for a real provider network.
#   2  fewer frames were decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real provider service.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/provider_ethernet_oam_abuse_lab.sh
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
LEVEL=4
FIRST_TXID=1
FRAME_COUNT=3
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

# The receiver decodes CFM frames from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import sys, time, struct
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
LOG = []

def mac(b):
    return ":".join(f"{x:02x}" for x in b)

def handle(p):
    raw = bytes(p)
    # Outer Ethernet 14, then CFM: MEL/version octet, opcode, flags, first TLV offset, transaction identifier 4.
    if raw[12:14] != b"\x89\x02" or len(raw) < 14 + 8:
        return
    level = raw[14] >> 5
    version = raw[14] & 0x1F
    opcode = raw[15]
    tlv_offset = raw[17]
    (txid,) = struct.unpack_from(">I", raw, 18)
    LOG.append(f"cfm level={level} version={version} opcode={opcode} tlv_offset={tlv_offset} txid={txid} "
               f"src={mac(raw[6:12])} dst={mac(raw[0:6])}")

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("".join(line + "\n" for line in LOG))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends ${FRAME_COUNT} CFM loopback messages"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.provider_ethernet_oam_abuse import ProviderOamConfig, run_provider_oam
stats = run_provider_oam(
    ProviderOamConfig(iface="a-att", mode="loopback", level='"$LEVEL"', source_mac="'"$ATTACKER_MAC"'",
                      target_mac="'"$RECEIVER_MAC"'", transaction_id='"$FIRST_TXID"', count='"$FRAME_COUNT"',
                      interval='"$INTERVAL"'),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  CFM loopback messages sent: $SENT"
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

EXPECTED_PREFIX="cfm level=$LEVEL version=0 opcode=3 tlv_offset=4 "
EXPECTED_SUFFIX=" src=$ATTACKER_MAC dst=$RECEIVER_MAC"
DECODED="$(grep -cE "^${EXPECTED_PREFIX}txid=[0-9]+${EXPECTED_SUFFIX}\$" "$WORK/rx-log" 2>/dev/null || true)"
DECODED="${DECODED:-0}"

if [[ "$SENT" -lt 1 || "$DECODED" -lt "$FRAME_COUNT" ]]; then
    echo "Exchange: the receiver did not decode all ${FRAME_COUNT} loopback messages with the chosen level, origin MAC and target. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded ${DECODED} CFM loopback message(s) at maintenance level ${LEVEL} claiming origin MAC ${ATTACKER_MAC}. This shows the frames leave the attacker as built. No provider MEP or network was involved, so whether a provider answers or relays a forged message is not tested. Not validated for a real provider network."
exit 1
