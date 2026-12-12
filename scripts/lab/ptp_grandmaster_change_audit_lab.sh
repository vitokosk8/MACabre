#!/usr/bin/env bash
# PTP grandmaster change audit lab (Linux only, needs root). A negative control for the passive Announce audit: a
# grandmaster that keeps its quality and a clock that advertises a worse quality must produce no finding. Nothing here
# announces a better clock, impersonates a grandmaster or changes a clock.
#
# Topology, a direct veth link:
#
#   sender --(veth)-- detector
#
#   sender:   a lab script (scapy) that sends Announce messages on the PTP EtherType 0x88F7. Clock A (the grandmaster)
#             advertises priority1 128; clock B advertises priority1 200, which is worse.
#   detector: MACabre's grandmaster change audit (run_grandmaster_audit) on the detector interface. It listens for ten
#             seconds and reports its findings. The detector is the code under test.
#
# Expected result: no finding, and the audit counts every Announce frame it heard.
#
# What this lab shows: that the audit does not raise false alarms when the grandmaster stays the best clock and a
# worse clock is only announcing. It does NOT show that the audit detects a better clock claim on a real network: that
# case is covered by unit tests on in-memory frames, because creating it on the wire would mean announcing a better clock.
# The Announce message type value, the reserved octet and the identity length are not verified against the sources used,
# and the sender uses the same layout as the audit, so the lab checks wiring and parsing only.
#
# Exit codes:
#   1  the audit reported no finding and counted the Announce frames it heard. This is the only outcome on this
#      topology. It is "not validated" for a real PTP deployment.
#   2  the audit reported a finding, counted fewer frames than were sent, or a required tool is missing.
#   0  is never produced here; it is reserved for a run against a real PTP network you are authorized to audit.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/ptp_grandmaster_change_audit_lab.sh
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
SENDER_MAC="02:00:00:00:00:c0"
DETECTOR_MAC="02:00:00:00:00:c1"
GM_A="aaaaaaaaaaaaaaaa"
GM_B="bbbbbbbbbbbbbbbb"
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

cat > "$WORK/sender.py" <<'PYEOF'
import os, struct, time
from scapy.all import Ether, Raw, sendp

def announce(identity_hex, priority1):
    header = bytearray(34)
    header[0] = 0x0B
    header[1] = 0x02
    body = bytearray(30)
    body[13] = priority1
    body[14] = 6
    body[15] = 0x21
    body[16:18] = struct.pack(">H", 0x4E5D)
    body[18] = 128
    body[19:27] = bytes.fromhex(identity_hex)
    return bytes(header) + bytes(body)

frames = []
for _ in range(3):
    frames.append(Ether(src=os.environ["GM_A_MAC"], dst="01:1b:19:00:00:00", type=0x88F7)
                  / Raw(load=announce(os.environ["GM_A"], 128)))
    frames.append(Ether(src=os.environ["GM_B_MAC"], dst="01:1b:19:00:00:00", type=0x88F7)
                  / Raw(load=announce(os.environ["GM_B"], 200)))
for f in frames:
    sendp(f, iface="s-tx", verbose=False)
    time.sleep(0.3)
print(len(frames))
PYEOF

cat > "$WORK/detector.py" <<'PYEOF'
import os, threading
from macabre.attacks.ptp_grandmaster_change_audit import GrandmasterAuditConfig, run_grandmaster_audit
stop = threading.Event()
threading.Timer(float(os.environ["RUN_SECONDS"]), stop.set).start()
stats = run_grandmaster_audit(GrandmasterAuditConfig(iface="d-rx"), stop, lambda _s: None)
for f in stats.findings:
    print(f"finding kind={f.kind} domain={f.domain} identity={f.identity} detail={f.detail}")
print(f"frames_seen={stats.frames_seen}")
PYEOF

export GM_A GM_B RUN_SECONDS
echo "Phase 1: detector listens for ${RUN_SECONDS}s; sender emits Announce from a grandmaster and a worse clock"
ip netns exec detector env PYTHONPATH="$ROOT/src" "$PY" "$WORK/detector.py" >"$WORK/detector.out" 2>"$WORK/detector.err" &
DET_PID=$!
sleep 2

SENT="$(ip netns exec sender env GM_A="$GM_A" GM_B="$GM_B" GM_A_MAC=02:00:00:00:00:0a GM_B_MAC=02:00:00:00:00:0b \
    "$PY" "$WORK/sender.py" 2>"$WORK/sender.err" || echo 0)"
echo "  Announce reference frames sent: $SENT"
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

FINDINGS="$(grep -c '^finding kind=' "$WORK/detector.out" 2>/dev/null || true)"
FINDINGS="${FINDINGS:-0}"
HEARD="$(grep -oE '^frames_seen=[0-9]+' "$WORK/detector.out" 2>/dev/null | cut -d= -f2 || true)"
HEARD="${HEARD:-0}"

if [[ "$SENT" -lt 1 || "$FINDINGS" -ne 0 || "$HEARD" -lt "$SENT" ]]; then
    echo "Exchange: the audit reported a finding on clean reference traffic, or counted fewer frames than were sent. Result unreliable."
    exit 2
fi

echo "Result: the audit reported no finding with a stable grandmaster and a worse clock, and counted ${HEARD} of ${SENT} Announce frames. This does not show that the audit detects a better clock claim; unit tests cover that on in-memory frames. Not validated for a real PTP deployment: the Announce message type value, the reserved octet and the identity length are not verified against the sources used."
exit 1
