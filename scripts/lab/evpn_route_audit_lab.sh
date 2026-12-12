#!/usr/bin/env bash
# EVPN route audit lab (no root needed; no network). Builds a BGP capture file with two PEs and checks that the offline
# audit reports nothing for a legitimate MAC move. Nothing is sent to a router, no session is opened and no route is
# injected: the capture is written to a temporary directory and read back.
#
# The capture holds three EVPN route type 2 advertisements, in BGP UPDATE messages on port 179:
#   - MAC 02:00:00:00:00:a1 advertised by PE 10.0.0.1 with MAC Mobility sequence 1;
#   - the same MAC advertised by PE 10.0.0.2 with sequence 2 (a legitimate move: the sequence goes up);
#   - MAC 02:00:00:00:00:b1 advertised once by PE 10.0.0.1 with sequence 1.
# Expected result: three routes read and no finding.
#
# What this lab shows: that the offline audit reads the capture and does not raise false alarms on a legitimate move.
# It does NOT show that the audit detects duplicate advertisements or sequence regressions on a real network: those
# cases are covered by unit tests on in-memory routes. The path attribute codes, the EVPN AFI and SAFI, the sequence
# offset and the sticky bit are NOT verified against the sources used, and the capture is written with the same layout
# the audit reads, so the lab checks wiring and parsing only.
#
# Exit codes:
#   1  three routes were read and no finding was raised. This is the only outcome here. Not validated for a real network.
#   2  the audit raised a finding, read fewer routes than were written, or a required tool is missing.
#   0  is never produced here; it is reserved for a run against a real BGP capture you are authorized to audit.
#
# Usage:
#   scripts/lab/evpn_route_audit_lab.sh
#
# Requirements: the project virtualenv (.venv). Override the interpreter with PYTHON=/path/to/python.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
PCAP="$WORK/bgp-evpn.pcap"

cat > "$WORK/build.py" <<'PYEOF'
import struct, sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap

def route2(mac_hex):
    rd = bytes.fromhex("0001" + "0000" + "00000001")
    route = rd + bytes(10) + bytes(4) + bytes([48]) + bytes.fromhex(mac_hex) + bytes([0]) + bytes(3)
    return bytes([2, len(route)]) + route

def update(pe_ip, mac_hex, seq):
    mp = struct.pack(">HBB", 25, 70, 4) + bytes(map(int, pe_ip.split("."))) + bytes([0]) + route2(mac_hex)
    attrs = bytes([0x90, 14]) + struct.pack(">H", len(mp)) + mp
    value = bytes([6, 0, 1, 0]) + struct.pack(">I", seq)
    attrs += bytes([0xD0, 16]) + struct.pack(">H", len(value)) + value
    body = struct.pack(">H", 0) + struct.pack(">H", len(attrs)) + attrs
    return b"\xff" * 16 + struct.pack(">H", 19 + len(body)) + bytes([2]) + body

messages = [
    ("10.0.0.1", "0200000000a1", 1),
    ("10.0.0.2", "0200000000a1", 2),
    ("10.0.0.1", "0200000000b1", 1),
]
packets = []
seq_by_pe = {}  # each PE has its own TCP session, so each keeps its own sequence numbers
for pe, mac, sequence in messages:
    payload = update(pe, mac, sequence)
    seq = seq_by_pe.get(pe, 1000)
    packets.append(Ether() / IP(src=pe, dst="10.0.0.9") / TCP(sport=179, dport=40000, seq=seq, flags="PA") / Raw(load=payload))
    seq_by_pe[pe] = seq + len(payload)
wrpcap(sys.argv[1], packets)
print(len(messages))
PYEOF

cat > "$WORK/audit.py" <<'PYEOF'
import sys
from macabre.attacks.evpn_route_audit import EvpnAuditConfig, run_evpn_audit
import threading
stats = run_evpn_audit(EvpnAuditConfig(pcap_path=sys.argv[1]), threading.Event(), lambda _s: None)
for f in stats.findings:
    print(f"finding kind={f.kind} rd={f.rd} mac={f.mac} subject={f.subject} detail={f.detail}")
print(f"routes_seen={stats.routes_seen}")
PYEOF

WRITTEN="$("$PY" "$WORK/build.py" "$PCAP" 2>"$WORK/build.err" || echo 0)"
echo "Phase 1: wrote ${WRITTEN} route type 2 advertisements to a capture file"
echo

echo "Phase 2: offline audit of the capture"
PYTHONPATH="$ROOT/src" "$PY" "$WORK/audit.py" "$PCAP" >"$WORK/audit.out" 2>"$WORK/audit.err" || true
sed 's/^/  /' "$WORK/audit.out" 2>/dev/null || true
if [[ -s "$WORK/audit.err" ]]; then
    tail -n 3 "$WORK/audit.err" | sed 's/^/    /'
fi
echo

FINDINGS="$(grep -c '^finding kind=' "$WORK/audit.out" 2>/dev/null || true)"
FINDINGS="${FINDINGS:-0}"
READ="$(grep -oE '^routes_seen=[0-9]+' "$WORK/audit.out" 2>/dev/null | cut -d= -f2 || true)"
READ="${READ:-0}"

if [[ "$WRITTEN" -lt 1 || "$FINDINGS" -ne 0 || "$READ" -lt "$WRITTEN" ]]; then
    echo "Exchange: the audit raised a finding on the legitimate move, or read fewer routes than were written. Result unreliable."
    exit 2
fi

echo "Result: the audit read ${READ} of ${WRITTEN} route type 2 advertisements and raised no finding on a legitimate MAC move. This does not show that the audit detects duplicate advertisements or sequence regressions; unit tests cover those on in-memory routes. Not validated for a real network: the path attribute codes, the EVPN AFI and SAFI, the sequence offset and the sticky bit are not verified against the sources used."
exit 1
