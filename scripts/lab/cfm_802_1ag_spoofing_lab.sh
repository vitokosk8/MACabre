#!/usr/bin/env bash
# CFM / 802.1ag spoofing lab (Linux only, needs root). Wire-format check of forged CCMs over a direct link.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- receiver
#
#   attacker: MACabre's CFM module. It sends CCMs as MEP 12 in maintenance association "md-lab" at
#             MD level 5, with the RDI flag clear.
#   receiver: a host that captures the frames and decodes them with its own parser, written in the
#             lab (it does not import MACabre). It checks the multicast destination for the MD
#             level, EtherType 0x8902, the header fields, the first TLV offset, the MEP ID, the MEG ID
#             and the end TLV, and writes what it decoded.
#
# What this lab shows: that the CCMs leave the attacker in the 802.1ag layout for the identity the
# operator chose.
#
# What it does NOT show: any MEP behaviour. A receiving MEP compares the CCM against its own
# configuration and raises defects in its own state machine. A Linux host does not run CFM. Whether a
# MEP reports a mismerge, an unexpected MEP or a remote defect is not tested here. The MEG ID format
# octet (2) and the reserved octets are taken from the module, not checked against a standard copy.
#
# Exit codes:
#   1  the receiver decoded at least one valid CCM for MEP 12 in "md-lab" at MD level 5. This is the
#      only outcome on this topology. It is "not validated" for a real MEP.
#   2  no valid CCM was decoded, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real MEP.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/cfm_802_1ag_spoofing_lab.sh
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
MD_LEVEL=5
MEP_ID=12
MAID="md-lab"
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

# The receiver decodes CCMs from the wire, with its own code.
cat > "$WORK/receiver.py" <<'EOF'
import sys, time
from scapy.all import AsyncSniffer

iface, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
LOG = []

def decode(raw):
    if len(raw) != 89 or raw[12:14] != b"\x89\x02":
        return None
    dst = raw[0:6]
    if dst[0:5] != bytes.fromhex("0180c20000") or dst[5] & 0xF0 != 0x30:
        return None
    md_level = dst[5] & 0x0F
    pdu = raw[14:]
    if pdu[0] >> 5 != md_level or pdu[0] & 0x1F != 0:
        return None
    if pdu[1] != 0x01 or pdu[3] != 70 or pdu[4:8] != bytes(4):
        return None
    mep = int.from_bytes(pdu[8:10], "big") & 0x1FFF
    meg = pdu[10:58]
    if meg[0] != 0x02:
        return None
    name_len = meg[1]
    name = meg[2:2 + name_len].decode("ascii", "replace")
    if pdu[58:74] != bytes(16) or pdu[74] != 0x00:
        return None
    return md_level, mep, name, (pdu[2] >> 7) & 1

def handle(p):
    decoded = decode(bytes(p))
    if decoded is not None:
        md, mep, name, rdi = decoded
        LOG.append(f"md={md} mep={mep} maid={name} rdi={rdi}")

sniffer = AsyncSniffer(iface=iface, prn=handle, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("\n".join(LOG) + ("\n" if LOG else ""))
EOF

echo "Phase 1: receiver captures for ${RUN_SECONDS}s; attacker sends CCMs as MEP ${MEP_ID} in ${MAID}"
ip netns exec receiver "$PY" "$WORK/receiver.py" r-recv "$WORK/rx-log" "$RUN_SECONDS" \
    >"$WORK/receiver.out" 2>"$WORK/receiver.err" &
RX_PID=$!
sleep 2

SEND_CODE='
import threading
from macabre.attacks.cfm_802_1ag_spoofing import CfmCcmConfig, run_cfm_ccm
stats = run_cfm_ccm(
    CfmCcmConfig(iface="a-att", md_level='"$MD_LEVEL"', mep_id='"$MEP_ID"', maid="'"$MAID"'",
                 source_mac="'"$ATTACKER_MAC"'", count=3, interval=0.5),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
SENT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$SEND_CODE" 2>"$WORK/attacker.err" || echo 0)"
echo "  CCMs sent: $SENT"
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

EXPECTED="md=$MD_LEVEL mep=$MEP_ID maid=$MAID rdi=0"
DECODED="$(grep -cFx "$EXPECTED" "$WORK/rx-log" 2>/dev/null || echo 0)"

if [[ "$SENT" -lt 1 || "$DECODED" -lt 1 ]]; then
    echo "Exchange: no valid CCM with the chosen identity was decoded. Result unreliable."
    exit 2
fi

echo "Result: the receiver decoded $DECODED valid CCM(s) as MEP $MEP_ID in $MAID at MD level $MD_LEVEL, 89-octet frames. This shows the CCMs leave the attacker in the 802.1ag layout. No MEP was involved, so whether a MEP reports a mismerge or a defect is not tested. Not validated for a real MEP."
exit 1
