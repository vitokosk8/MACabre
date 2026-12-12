#!/usr/bin/env bash
# 802.1AS gPTP audit lab (Linux only, needs root). Checks that the passive gPTP audit raises the expected finding on
# controlled reference traffic over a direct link. Nothing here is an attack: the sender emits benign gPTP headers with
# no time values that would move a clock, and the audit only listens. No grandmaster, no boundary clock and no TSN
# network are involved.
#
# Topology, a direct veth link:
#
#   sender --(veth)-- detector
#
#   sender:   a lab script (scapy) that sends reference gPTP traffic from two source port identities:
#             source A sends three Sync messages and three Follow_Up messages with a zero rate offset, and source B
#             sends one Pdelay_Resp. Source A is the only peer on the detector's known list.
#   detector: MACabre's gPTP audit (run_gptp_audit) on the detector interface. It listens for ten seconds and reports
#             its findings. The detector is the code under test; the sender is not.
#
# Expected finding: exactly one unexpected_pdelay_responder for source B. Any other finding, or none, fails the lab.
#
# What this lab shows: that the audit raises the finding it should for controlled traffic. It does NOT show whether a
# real device sends these messages, nor that the Pdelay message numbers, the Follow_Up TLV layout or the rate-offset
# scale match a real gPTP stack. Those are not verified against the sources used, so the result is marked as such.
#
# Exit codes:
#   1  the audit raised exactly the expected finding on the controlled traffic. This is the only outcome on this
#      topology. It is "not validated" for a real TSN network.
#   2  the expected finding was missing or extra findings appeared, or a required tool is missing. Result unreliable.
#   0  is never produced here; it is reserved for a run against a real network you are authorized to audit.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/gptp_802_1as_audit_lab.sh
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
SENDER_MAC="02:00:00:00:00:d0"
DETECTOR_MAC="02:00:00:00:00:d1"
SOURCE_A="aaaaaaaaaaaaaaaa0001"
SOURCE_B="bbbbbbbbbbbbbbbb0001"
RUN_SECONDS=10
WORK="$(mktemp -d)"

stop_lab() {
    for ns in sender detector; do
        ip netns del "$ns" 2>/dev/null || true
    done
}
cleanup() {
    stop_lab
    rm -rf "$WORK"
}
trap cleanup EXIT

stop_lab

ip netns add sender
ip netns add detector
ip link add s-tx type veth peer name d-rx
ip link set s-tx netns sender
ip link set d-rx netns detector

ip netns exec sender ip link set lo up
ip netns exec sender ip link set s-tx address "$SENDER_MAC"
ip netns exec sender ip link set s-tx up
ip netns exec detector ip link set lo up
ip netns exec detector ip link set d-rx address "$DETECTOR_MAC"
ip netns exec detector ip link set d-rx up

SEND_CODE='
import struct, time
from scapy.all import Ether, Raw, sendp

def header(msg_type, source, seq):
    h = bytearray(34)
    h[0] = msg_type
    h[1] = 0x02
    h[4] = 0
    h[20:30] = bytes.fromhex("'"$SOURCE_A"'" if source == "A" else "'"$SOURCE_B"'")
    h[30:32] = struct.pack(">H", seq)
    return bytes(h)

def frame(dst, msg_type, source, seq, body=b""):
    return Ether(src="'"$SENDER_MAC"'", dst=dst, type=0x88F7) / Raw(load=header(msg_type, source, seq) + body)

SYNC_DST = "01:1b:19:00:00:00"
PDELAY_DST = "01:80:c2:00:00:0e"
origin = bytes(10)
tlv = struct.pack(">HH", 0x0003, 28) + bytes.fromhex("0080c2") + bytes.fromhex("000001") + struct.pack(">i", 0) + bytes(18)
for seq in (1, 2, 3):
    sendp(frame(SYNC_DST, 0x0, "A", seq), iface="s-tx", verbose=False)
    sendp(frame(SYNC_DST, 0x8, "A", seq, origin + tlv), iface="s-tx", verbose=False)
    time.sleep(0.3)
sendp(frame(PDELAY_DST, 0x3, "B", 1), iface="s-tx", verbose=False)
print(7)
'

echo "Phase 1: detector listens for ${RUN_SECONDS}s; sender emits reference gPTP traffic"
DETECT_CODE='
import threading
from macabre.attacks.gptp_802_1as_audit import GptpAuditConfig, run_gptp_audit
stop = threading.Event()
threading.Timer('"$RUN_SECONDS"', stop.set).start()
stats = run_gptp_audit(
    GptpAuditConfig(iface="d-rx", known_sources=("'"$SOURCE_A"'",), max_rate_ppm=100.0),
    stop,
    lambda _s: None,
)
for f in stats.findings:
    print(f"finding kind={f.kind} domain={f.domain} source={f.source} detail={f.detail}")
print(f"frames_seen={stats.frames_seen}")
'
ip netns exec detector env PYTHONPATH="$ROOT/src" "$PY" -c "$DETECT_CODE" >"$WORK/detector.out" 2>"$WORK/detector.err" &
DET_PID=$!
sleep 2

SENT="$(ip netns exec sender "$PY" -c "$SEND_CODE" 2>"$WORK/sender.err" || echo 0)"
echo "  gPTP reference frames sent: $SENT"
wait "$DET_PID" 2>/dev/null || true
echo

echo "Phase 2: what the detector reported"
if [[ -s "$WORK/detector.out" ]]; then
    sed 's/^/  /' "$WORK/detector.out"
else
    echo "  no output"
    tail -n 3 "$WORK/detector.err" | sed 's/^/    /'
fi
echo

KINDS="$(grep -c '^finding kind=' "$WORK/detector.out" 2>/dev/null || true)"
KINDS="${KINDS:-0}"
EXPECTED_COUNT="$(grep -c "^finding kind=unexpected_pdelay_responder domain=0 source=$SOURCE_B " "$WORK/detector.out" 2>/dev/null || true)"
EXPECTED_COUNT="${EXPECTED_COUNT:-0}"

if [[ "$SENT" -lt 1 || "$EXPECTED_COUNT" -ne 1 || "$KINDS" -ne 1 ]]; then
    echo "Exchange: the detector did not report exactly the expected unexpected_pdelay_responder finding for source B. Result unreliable."
    exit 2
fi

echo "Result: the audit raised exactly one unexpected_pdelay_responder finding for source B on controlled reference traffic, and no other finding. Not validated for a real TSN network: the Pdelay message numbers, the Follow_Up TLV layout and the rate-offset scale are not verified against the sources used."
exit 1
