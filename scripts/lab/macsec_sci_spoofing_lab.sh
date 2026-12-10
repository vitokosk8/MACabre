#!/usr/bin/env bash
# MACsec SCI spoofing lab (Linux only, needs root). Wire-format check of forged SecTAG frames over a
# direct link. No MACsec peer and no key are involved.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's MACsec SCI module. It sends frames with EtherType 0x88E5 and a SecTAG that
#             claims SCI 02:00:00:00:00:c0 port 1, association 0, starting at packet number 1, with
#             the E and C bits set. The payload and ICV are placeholders.
#   receiver: a host that captures the frames and decodes the SecTAG with its own parser, written in the
#             lab (it does not import MACabre). It checks the EtherType, the frame length, the SC bit,
#             the SCI and the packet numbers, and writes what it decoded.
#
# What this lab shows: that the frames leave the attacker with the SecTAG layout the module builds, for
# the SCI the operator chose.
#
# What it does NOT show: how a MACsec receiver handles an unknown SCI. A real receiver checks the SCI
# against its secure channels and counts or drops unknown ones; a Linux host with no MACsec does not.
# The SCI split (6-octet MAC plus 2-octet port) and the receiver behaviour are not tested here.
#
# Exit codes:
#   1  the receiver decoded at least one valid SecTAG frame claiming the chosen SCI. This is the only
#      outcome on this topology. It is "not validated" for a real MACsec receiver.
#   2  no valid frame was decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real MACsec receiver.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/macsec_sci_spoofing_lab.sh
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
SCI_PORT=1
ASSOCIATION=0
FIRST_PN=1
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
    tci = tag[0]
    if tci & 0x80 or not tci & 0x20:
        return None  # version bit must be clear; SC must be set so the SCI is present
    association = tci & 0x03
    if tag[1] != 0:
        return None
    pn = int.from_bytes(tag[2:6], "big")
    if pn == 0:
        return None
    sci_mac = ":".join(f"{b:02x}" for b in tag[6:12])
    sci_port = int.from_bytes(tag[12:14], "big")
    es = (tci >> 6) & 1
    encrypt = (tci >> 2) & 3 == 3
    return sci_mac, sci_port, association, pn, es, encrypt

def handle(p):
    decoded = decode(bytes(p))
    if decoded is not None:
        sci_mac, sci_port, association, pn, es, encrypt = decoded
        LOG.append(f"sci={sci_mac}/{sci_port} an={association} pn={pn} es={es} encrypt={int(encrypt)}")

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("\n".join(LOG) + ("\n" if LOG else ""))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends ${FRAME_COUNT} MACsec frames claiming SCI ${ATTACKER_MAC}/${SCI_PORT}"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.macsec_sci_spoofing import SciConfig, run_macsec_sci
stats = run_macsec_sci(
    SciConfig(iface="a-att", sci_mac="'"$ATTACKER_MAC"'", sci_port='"$SCI_PORT"',
              association='"$ASSOCIATION"', packet_number='"$FIRST_PN"',
              source_mac="'"$ATTACKER_MAC"'", count='"$FRAME_COUNT"', interval=0.5),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  MACsec frames sent: $SENT"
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

DECODED="$(grep -c "^sci=$ATTACKER_MAC/$SCI_PORT an=$ASSOCIATION " "$WORK/rx-log" 2>/dev/null || echo 0)"

if [[ "$SENT" -lt 1 || "$DECODED" -lt 1 ]]; then
    echo "Exchange: no valid MACsec frame claiming the chosen SCI was decoded. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded $DECODED valid SecTAG frame(s) claiming SCI $ATTACKER_MAC/$SCI_PORT, 61-octet frames. This shows the frames leave the attacker with the module's SecTAG layout. No MACsec receiver was involved, so how an unknown SCI is handled is not tested. Not validated for a real MACsec receiver."
exit 1
