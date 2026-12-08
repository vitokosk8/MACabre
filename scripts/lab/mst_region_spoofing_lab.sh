#!/usr/bin/env bash
# MST region spoofing lab (Linux only, needs root). Delivery check only.
#
# Topology, a direct veth link with no switch in between:
#
#   attacker --(veth)-- receiver
#
#   The Linux bridge does not forward frames to the STP group address by default, so a bridge
#   would drop the BPDUs before the receiver. A direct link keeps them intact.
#
#   attacker: MACabre's MST sender. It sends MST BPDUs for region LAB-REGION, revision 5.
#   receiver: sniffs the STP group address, reads the MST configuration identifier of each MST
#             BPDU (version 3, type 0x02) and checks the name, revision and digest it carries.
#
# What this lab shows: that an MST BPDU with the chosen region name, revision and digest leaves
# the attacker and reaches a host with those fields unchanged.
#
# What it does NOT show: whether a switch accepts the sender as part of its region, whether it
# reports the mismatch, or which instance a VLAN ends up in. The Linux kernel runs 802.1D Spanning
# Tree and does not implement MSTP, so no Linux host in this lab can run the region check. That
# needs an MSTP switch with the attacker on the port under test, and the region configuration
# recorded on both sides.
#
# Exit codes:
#   1  the MST BPDUs were delivered with the expected region name, revision and digest. This is the
#      only outcome on this topology. It is "not validated" for region acceptance: it proves
#      delivery of the fields, not a region change.
#   2  a BPDU did not reach the receiver, or a required tool is missing. The delivery check is
#      unreliable, so do not use the result.
#   0  is never produced here; it is reserved for an MSTP switch run that shows the region change.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/mst_region_spoofing_lab.sh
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
ATTACKER_MAC="02:00:00:00:00:70"
RECEIVER_MAC="02:00:00:00:00:71"
REGION_NAME="LAB-REGION"
REVISION=5
DIGEST_HEX="000102030405060708090a0b0c0d0e0f"
LISTEN_SECONDS=8
WORK="$(mktemp -d)"

stop_lab() {
    for ns in receiver attacker; do
        ip netns del "$ns" 2>/dev/null || true
    done
}
cleanup() {
    stop_lab
    rm -rf "$WORK"
}
trap cleanup EXIT

stop_lab

ip netns add receiver
ip netns add attacker
ip link add h-att type veth peer name h-rcv
ip link set h-att netns attacker
ip link set h-rcv netns receiver

ip netns exec receiver ip link set lo up
ip netns exec receiver ip link set h-rcv address "$RECEIVER_MAC"
ip netns exec receiver ip link set h-rcv up
ip netns exec attacker ip link set lo up
ip netns exec attacker ip link set h-att address "$ATTACKER_MAC"
ip netns exec attacker ip link set h-att up

# Reads each MST BPDU on the STP group address and prints the name, revision and digest it carries.
cat > "$WORK/classify.py" <<'EOF'
import sys
from scapy.all import sniff

wait, expected_name, expected_revision, expected_digest = (
    float(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4],
)
found = []

def got(frame):
    # Read the raw bytes: a received 802.3 frame may dissect as Dot3, not Ether.
    raw = bytes(frame)
    if len(raw) < 14 + 3 + 38 + 51 or raw[0:6] != bytes.fromhex("0180c2000000"):
        return
    if raw[14:17] != b"\x42\x42\x03":
        return
    bpdu = raw[17:]
    if bpdu[0:2] != b"\x00\x00" or bpdu[2] != 3 or bpdu[3] != 0x02:
        return
    name = bpdu[39:71].rstrip(b"\x00").decode("utf-8", "replace")
    revision = int.from_bytes(bpdu[71:73], "big")
    digest = bpdu[73:89].hex()
    found.append((name, revision, digest))

sniff(iface="h-rcv", prn=got, store=False, timeout=wait)
ok = [f for f in found if f == (expected_name, expected_revision, expected_digest)]
print(f"mst_bpdus {len(found)}")
print(f"matching {len(ok)}")
EOF

ip netns exec receiver "$PY" "$WORK/classify.py" "$LISTEN_SECONDS" "$REGION_NAME" "$REVISION" "$DIGEST_HEX" \
    >"$WORK/counts" 2>"$WORK/receiver.err" &
RECEIVER_PID=$!
sleep 2

echo "Phase 1: send MST BPDUs for region $REGION_NAME, revision $REVISION, from $ATTACKER_MAC on the direct link"
ATTACK_CODE='
import threading
from macabre.attacks.mst_region_spoofing import MstRegionSpoofingConfig, run_mst_region_spoofing
stats = run_mst_region_spoofing(
    MstRegionSpoofingConfig(
        iface="h-att",
        region_name="'"$REGION_NAME"'",
        revision='"$REVISION"',
        digest_hex="'"$DIGEST_HEX"'",
        count=2,
        interval=0.5,
    ),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$ATTACK_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  MST BPDUs sent: $SENT"
wait "$RECEIVER_PID" 2>/dev/null || true
echo

echo "Phase 2: delivery at the receiver"
sed 's/^/  /' "$WORK/counts"
MATCHING="$(awk '$1 == "matching" {print $2}' "$WORK/counts")"
echo

if [[ "$SENT" != "2" || "${MATCHING:-0}" -lt 1 ]]; then
    echo "Delivery: the MST BPDUs did not reach the receiver with the expected fields (sent: $SENT, matching: ${MATCHING:-0}). Result unreliable."
    echo "  attacker error (last lines):"
    tail -n 3 "$WORK/attacker.err" | sed 's/^/    /'
    echo "  receiver error (last lines):"
    tail -n 3 "$WORK/receiver.err" | sed 's/^/    /'
    exit 2
fi

echo "Result: MST BPDUs for region $REGION_NAME, revision $REVISION, with the chosen digest were delivered over a direct link. This shows delivery only. No switch was in the path, and the Linux kernel does not run MSTP, so region acceptance is not tested here. Not validated for region change."
exit 1
