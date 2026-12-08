#!/usr/bin/env bash
# RSTP proposal and agreement abuse lab (Linux only, needs root). Delivery check only.
#
# Topology, a direct veth link with no switch in between:
#
#   attacker --(veth)-- receiver
#
#   The Linux bridge does not forward frames to the STP group address by default, so a bridge
#   would drop the BPDUs before the receiver. A direct link keeps them intact.
#
#   attacker: MACabre's RSTP sender. It sends one proposal and one agreement.
#   receiver: sniffs the STP group address and counts RST BPDUs (version 2, type 0x02) by flag.
#
# What this lab shows: that a proposal and an agreement leave the attacker as RST BPDUs with the
# right flags, and reach a host unchanged.
#
# What it does NOT show: whether a switch moves a port to forwarding after a proposal or an
# agreement, how fast, or whether it logs the handshake. The Linux kernel runs 802.1D Spanning Tree
# and does not implement the RSTP handshake, so no Linux host in this lab can test that behaviour.
# That needs a switch running RSTP, with the attacker on the port under test.
#
# Exit codes:
#   1  one proposal and one agreement were delivered with their flags. This is the only outcome on
#      this topology. It is "not validated" for convergence: it proves delivery, not a transition.
#   2  a BPDU did not reach the receiver, or a required tool is missing. The delivery check is
#      unreliable, so do not use the result.
#   0  is never produced here; it is reserved for a switch run that shows the transition.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/rstp_proposal_agreement_abuse_lab.sh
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
ATTACKER_MAC="02:00:00:00:00:60"
RECEIVER_MAC="02:00:00:00:00:61"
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

# Counts RST BPDUs by kind on the STP group address and prints one line per kind.
cat > "$WORK/classify.py" <<'EOF'
import sys
from collections import Counter
from scapy.all import sniff

wait = float(sys.argv[1])
seen = Counter()

def kind(frame):
    # Read the raw bytes: after the 14-byte Ethernet header come the 3-byte LLC header and the BPDU.
    raw = bytes(frame)
    if len(raw) < 14 + 3 + 5 or raw[14:17] != b"\x42\x42\x03":
        return None
    bpdu = raw[17:]
    if bpdu[0:2] != b"\x00\x00":
        return None
    version, bpdu_type, flags = bpdu[2], bpdu[3], bpdu[4]
    if version != 2 or bpdu_type != 0x02:
        return None
    if flags & 0x40:
        return "agreement"
    if flags & 0x02:
        return "proposal"
    return None

def got(frame):
    # Read the raw bytes: a received 802.3 frame may dissect as Dot3, not Ether.
    if bytes(frame)[0:6] != bytes.fromhex("0180c2000000"):
        return
    name = kind(frame)
    if name:
        seen[name] += 1

sniff(iface="h-rcv", prn=got, store=False, timeout=wait)
for name in ("proposal", "agreement"):
    print(f"{name} {seen[name]}")
EOF

ip netns exec receiver "$PY" "$WORK/classify.py" "$LISTEN_SECONDS" \
    >"$WORK/counts" 2>"$WORK/receiver.err" &
RECEIVER_PID=$!
sleep 2

echo "Phase 1: send one proposal and one agreement from $ATTACKER_MAC on the direct link"
ATTACK_CODE='
import threading
from macabre.attacks.rstp_proposal_agreement_abuse import RstpProposalAgreementConfig, run_rstp_proposal_agreement
total = 0
for mode in ("proposal", "agreement"):
    stats = run_rstp_proposal_agreement(
        RstpProposalAgreementConfig(iface="h-att", mode=mode, count=1, interval=0.5),
        threading.Event(),
        lambda _s: None,
    )
    total += stats.frames
print(total)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$ATTACK_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  BPDUs sent: $SENT"
wait "$RECEIVER_PID" 2>/dev/null || true
echo

echo "Phase 2: delivery at the receiver, by kind"
sed 's/^/  /' "$WORK/counts"
PROPOSALS="$(awk '$1 == "proposal" {print $2}' "$WORK/counts")"
AGREEMENTS="$(awk '$1 == "agreement" {print $2}' "$WORK/counts")"
echo

if [[ "$SENT" != "2" || "${PROPOSALS:-0}" -lt 1 || "${AGREEMENTS:-0}" -lt 1 ]]; then
    echo "Delivery: a BPDU did not reach the receiver with its flags (sent: $SENT, proposals: ${PROPOSALS:-0}, agreements: ${AGREEMENTS:-0}). Result unreliable."
    echo "  attacker error (last lines):"
    tail -n 3 "$WORK/attacker.err" | sed 's/^/    /'
    echo "  receiver error (last lines):"
    tail -n 3 "$WORK/receiver.err" | sed 's/^/    /'
    exit 2
fi

echo "Result: one proposal and one agreement were delivered with their flags over a direct link. This shows delivery only. No switch was in the path, and the Linux kernel does not run the RSTP handshake, so the port transition is not tested here. Not validated for convergence."
exit 1
