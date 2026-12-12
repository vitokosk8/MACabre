#!/usr/bin/env bash
# MKA audit lab (Linux only, needs root). A negative control for the passive MKA audit: two legitimate peers send
# MKPDU-shaped reference frames with different Member Identifiers and only one Key Server, and the audit must report
# nothing. No participant is impersonated, no key is derived, no ICV is computed and no SAK is distributed.
#
# Topology, a direct veth link:
#
#   sender --(veth)-- detector
#
#   sender:   a lab script (scapy) that sends reference MKPDU frames from two source MACs. Peer A is the Key Server
#             (Key Server bit set); peer B is not. Each has its own Member Identifier. Both use the expected CKN.
#   detector: MACabre's MKA audit (run_mka_audit) on the detector interface, with the expected CKN given. It listens
#             for ten seconds and reports its findings. The detector is the code under test.
#
# Expected result: no finding, and the audit counts every reference frame it heard.
#
# What this lab shows: that the audit does not raise false alarms on a clean two-peer exchange and that it counts the
# frames it parses. It does NOT show that the audit detects an impersonation or a Key Server conflict on a real
# network: those cases are covered by unit tests on in-memory frames only, because creating them on the wire would mean
# generating impersonation traffic. The MKPDU offsets, the flags octet and the identifier lengths are not verified
# against the sources used, and the sender uses the same layout as the audit, so the lab checks wiring and parsing
# only. The result is marked as not validated.
#
# Exit codes:
#   1  the audit reported no finding and counted the reference frames it heard. This is the only outcome on this
#      topology. It is "not validated" for a real MKA deployment.
#   2  the audit reported a finding, counted fewer frames than were sent, or a required tool is missing.
#   0  is never produced here; it is reserved for a run against a real MACsec network you are authorized to audit.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/mka_audit_lab.sh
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
SENDER_MAC="02:00:00:00:00:e0"
DETECTOR_MAC="02:00:00:00:00:e1"
PEER_A_MAC="02:00:00:00:00:a1"
PEER_B_MAC="02:00:00:00:00:b1"
CKN="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
MI_A="111111111111111111111111"
MI_B="222222222222222222222222"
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

# Reference frames: two legitimate peers, one Key Server. Built here from the same layout the audit reads.
cat > "$WORK/sender.py" <<'EOF'
import os, time
from scapy.all import Ether, Raw, sendp

def mkpdu(src_mac, mi_hex, key_server, ckn_hex, mn):
    flags = 0x80 if key_server else 0x00
    basic = bytes([1, 10, flags, 0]) + bytes.fromhex(mi_hex) + mn.to_bytes(4, "big") + bytes(4) + bytes.fromhex(ckn_hex)
    body = basic[:3] + bytes([len(basic) - 4]) + basic[4:]
    eapol = bytes([3, 0x05]) + len(body).to_bytes(2, "big")
    return Ether(src=src_mac, dst="01:80:c2:00:00:03", type=0x888E) / Raw(load=eapol + body)

frames = []
for mn in (1, 2, 3):
    frames.append(mkpdu(os.environ["PEER_A_MAC"], os.environ["MI_A"], True, os.environ["CKN"], mn))
    frames.append(mkpdu(os.environ["PEER_B_MAC"], os.environ["MI_B"], False, os.environ["CKN"], mn))
for f in frames:
    sendp(f, iface="s-tx", verbose=False)
    time.sleep(0.3)
print(len(frames))
EOF

cat > "$WORK/detector.py" <<'EOF'
import os, threading
from macabre.attacks.mka_audit import MkaAuditConfig, run_mka_audit
stop = threading.Event()
threading.Timer(float(os.environ["RUN_SECONDS"]), stop.set).start()
stats = run_mka_audit(MkaAuditConfig(iface="d-rx", known_ckns=(os.environ["CKN"],)), stop, lambda _s: None)
for f in stats.findings:
    print(f"finding kind={f.kind} ckn={f.ckn} subject={f.subject} detail={f.detail}")
print(f"frames_seen={stats.frames_seen}")
EOF

export PEER_A_MAC PEER_B_MAC CKN MI_A MI_B RUN_SECONDS
echo "Phase 1: detector listens for ${RUN_SECONDS}s; sender emits two legitimate peers' reference MKPDUs"
ip netns exec detector env PYTHONPATH="$ROOT/src" "$PY" "$WORK/detector.py" >"$WORK/detector.out" 2>"$WORK/detector.err" &
DET_PID=$!
sleep 2

SENT="$(ip netns exec sender env PEER_A_MAC="$PEER_A_MAC" PEER_B_MAC="$PEER_B_MAC" CKN="$CKN" MI_A="$MI_A" MI_B="$MI_B" \
    "$PY" "$WORK/sender.py" 2>"$WORK/sender.err" || echo 0)"
echo "  MKPDU reference frames sent: $SENT"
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

echo "Result: the audit reported no finding on two legitimate peers and counted ${HEARD} of ${SENT} reference MKPDU frames. This does not show that the audit detects impersonation or a Key Server conflict, which unit tests cover on in-memory frames. Not validated for a real MKA deployment: the MKPDU offsets, the flags octet and the identifier lengths are not verified against the sources used."
exit 1
