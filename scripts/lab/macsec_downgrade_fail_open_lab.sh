#!/usr/bin/env bash
# MACsec downgrade / fail-open lab (Linux only, needs root). Wire-format check of plain frames sent onto a
# segment that should be MACsec-only, over a direct link. No MACsec port and no key are involved.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's downgrade module. It sends three plain Ethernet II frames with EtherType 0x0800 and
#             the payload "MACabre downgrade probe", with no SecTAG.
#   receiver: a host that captures the frames and checks them with its own parser, written in the lab (it
#             does not import MACabre). It checks the EtherType and the payload and counts the matches.
#
# What this lab shows: that the plain frames leave the attacker with the layout the module builds, with no
# SecTAG.
#
# What it does NOT show: whether a port that should require MACsec forwards them. That depends on the
# device's configuration. A Linux host with no MACsec port is not one, so no forwarding decision is made
# here.
#
# Exit codes:
#   1  the receiver decoded all three plain frames with the expected EtherType and payload. This is the
#      only outcome on this topology. It is "not validated" for a real MACsec port.
#   2  the expected frames were not decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real MACsec port.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/macsec_downgrade_fail_open_lab.sh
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
ETHERTYPE="0x0800"
PAYLOAD="MACabre downgrade probe"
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

# The receiver checks plain frames from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import sys, time
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
PAYLOAD = b"MACabre downgrade probe"
LOG = []

def handle(p):
    raw = bytes(p)
    # Ethernet 14 + payload; EtherType 0x0800 and no SecTAG (0x88E5 would be MACsec).
    if raw[12:14] == b"\x08\x00" and raw[14:14 + len(PAYLOAD)] == PAYLOAD:
        LOG.append(f"ethertype=0x0800 len={len(raw)} payload=match")

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("\n".join(LOG) + ("\n" if LOG else ""))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends ${FRAME_COUNT} plain frames with EtherType ${ETHERTYPE}"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.macsec_downgrade_fail_open import DowngradeConfig, run_macsec_downgrade
stats = run_macsec_downgrade(
    DowngradeConfig(iface="a-att", ethertype='"$ETHERTYPE"', payload=b"'"$PAYLOAD"'",
                    source_mac="'"$ATTACKER_MAC"'", count='"$FRAME_COUNT"', interval=0.5),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  plain frames sent: $SENT"
wait "$RX_PID" 2>/dev/null || true
echo

echo "Phase 2: what the receiver matched"
if [[ -s "$WORK/rx-log" ]]; then
    sed 's/^/  /' "$WORK/rx-log"
else
    echo "  nothing matched"
    tail -n 3 "$WORK/receiver.err" | sed 's/^/    /'
fi
echo

DECODED="$(grep -c "^ethertype=0x0800 len=37 payload=match$" "$WORK/rx-log" 2>/dev/null || echo 0)"

if [[ "$SENT" -lt 1 || "$DECODED" -lt "$FRAME_COUNT" ]]; then
    echo "Exchange: the receiver did not match all ${FRAME_COUNT} plain frames. Result unreliable."
    exit 2
fi

echo "Result: the receiver matched ${DECODED} plain frame(s) with EtherType 0x0800 and no SecTAG, 37-octet frames. This shows the frames leave the attacker in the module's layout. No MACsec port was involved, so whether a port that should require MACsec forwards them is not tested. Not validated for a real MACsec port."
exit 1
