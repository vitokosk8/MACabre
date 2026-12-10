#!/usr/bin/env bash
# Ethernet OAM spoofing lab (Linux only, needs root). Wire-format check of Loopback Control OAMPDUs.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's Ethernet OAM module. It sends Loopback Control OAMPDUs with the enable command.
#   receiver: a host that captures the frames and decodes them with its own parser, written in the
#             lab (it does not import MACabre). It checks the destination, EtherType 0x8809, the OAM
#             subtype, the loopback code, the command, the flags and the padding, and writes what it
#             decoded.
#
# What this lab shows: that the OAMPDUs leave the attacker in the IEEE 802.3ah layout, and that the
# receiver decodes the loopback command the operator chose.
#
# What it does NOT show: any peer behaviour. A real OAM peer decides in its own state machine whether
# it honours a loopback command, depending on its OAM mode (active or passive) and on the discovery
# state. A Linux host does not run Ethernet OAM. Whether the port enters loopback is not tested here.
#
# Exit codes:
#   1  the receiver decoded at least one valid Loopback Control OAMPDU with the enable command and the
#      chosen flags. This is the only outcome on this topology. It is "not validated" for a real peer.
#   2  no valid OAMPDU was decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real peer.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/ethernet_oam_spoofing_lab.sh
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
ATTACKER_MAC="02:00:00:00:00:b0"
RECEIVER_MAC="02:00:00:00:00:b1"
FLAGS=16   # 0x0010, the module's default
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

# The receiver decodes OAMPDUs from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import struct, sys, time
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
DST = bytes.fromhex("0180c2000002")
LOG = []

def decode(raw):
    if len(raw) < 60 or raw[0:6] != DST or raw[12:14] != b"\x88\x09":
        return None
    payload = raw[14:]
    if payload[0] != 0x03 or payload[3] != 0x04:
        return None
    flags = struct.unpack_from(">H", payload, 1)[0]
    command = payload[4]
    if payload[5:] != bytes(len(payload) - 5):
        return None
    return flags, command, len(raw)

def handle(p):
    decoded = decode(bytes(p))
    if decoded is not None:
        flags, command, length = decoded
        LOG.append(f"flags={flags} command={command} length={length}")

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("\n".join(LOG) + ("\n" if LOG else ""))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends Loopback Control OAMPDUs"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.ethernet_oam_spoofing import OamLoopbackConfig, run_ethernet_oam_loopback
stats = run_ethernet_oam_loopback(
    OamLoopbackConfig(iface="a-att", command="enable", flags='"$FLAGS"',
                      source_mac="'"$ATTACKER_MAC"'", count=3, interval=0.5),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  OAMPDUs sent: $SENT"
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

EXPECTED="flags=$FLAGS command=1 length=60"
DECODED="$(grep -cFx "$EXPECTED" "$WORK/rx-log" 2>/dev/null || echo 0)"

if [[ "$SENT" -lt 1 || "$DECODED" -lt 1 ]]; then
    echo "Exchange: no valid enable OAMPDU with the chosen flags was decoded. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded $DECODED valid Loopback Control OAMPDU(s) with the enable command and flags $FLAGS, in 60-octet frames. This shows the OAMPDUs leave the attacker in the IEEE 802.3ah layout. No OAM peer was involved, so whether a peer enters loopback is not tested. Not validated for a real peer."
exit 1
