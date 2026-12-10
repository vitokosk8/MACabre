#!/usr/bin/env bash
# MC-LAG / vPC ICCP RG Connect lab, part 1 of 2 (local byte check, no network).
#
# This lab does not use a network topology. The RG Connect message cannot travel on the wire yet:
# ICCP runs inside an LDP session (RFC 7275), and the session (Hello, Initialization, Keepalive, ICCP
# capability) is part 2, not implemented. So this lab checks the message bytes only: it builds an RG
# Connect with MACabre's encoder, then decodes the bytes with a parser written in this script, and
# compares the fields it reads with the ones the operator chose.
#
# What this lab shows: the encoder writes the header, Message ID, RG ID TLV and Sender Name TLV in the
# order and layout RFC 7275 section 6 describes, as read by an independent decoder.
#
# What it does NOT show: that any PE accepts the message. Acceptance depends on the LDP session and the
# ICCP capability, and on the peer's redundancy group configuration. Not validated for any peer.
#
# Exit codes:
#   1  the independent decoder read back the chosen RG ID, sender name and message ID, and the header
#      and length are correct. This is the only outcome here. It is "not validated" for any peer.
#   2  the bytes did not decode to the chosen values, or Python is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real PE.
#
# Usage:
#   scripts/lab/mc_lag_iccp_rg_connect_lab.sh
#
# Requirements: the project virtualenv (.venv). Override the interpreter with PYTHON=/path/to/python.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
RG_ID=7
SENDER="pe-a"
MESSAGE_ID=16909060   # 0x01020304
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [[ ! -x "$PY" ]]; then
    echo "Missing Python interpreter: $PY" >&2
    exit 2
fi

cat > "$WORK/decode.py" <<'EOF'
import struct, sys
raw = bytes.fromhex(sys.argv[1])
rg_id, sender, message_id = int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
ok = True
msg_type, length = struct.unpack_from(">HH", raw, 0)
ok &= msg_type == 0x0700 and length == len(raw) - 4
got_id = struct.unpack_from(">I", raw, 4)[0]
ok &= got_id == message_id
t1, l1 = struct.unpack_from(">HH", raw, 8)
ok &= (t1, l1) == (0x0005, 4)
got_rg = struct.unpack_from(">I", raw, 12)[0]
ok &= got_rg == rg_id
t2, l2 = struct.unpack_from(">HH", raw, 16)
ok &= (t2, l2) == (0x0001, len(sender.encode())) and raw[20:] == sender.encode()
print(f"type=0x{msg_type:04x} length={length} message_id={got_id} rg_id={got_rg} sender={raw[20:].decode()}")
sys.exit(0 if ok else 1)
EOF

HEX="$(PYTHONPATH="$ROOT/src" "$PY" -c "
from macabre.attacks.mc_lag_iccp_rg_connect import RgConnect, encode_rg_connect
print(encode_rg_connect(RgConnect(rg_id=$RG_ID, sender_name='$SENDER', message_id=$MESSAGE_ID)).hex())
" 2>"$WORK/encode.err")" || { echo "Encoder failed:"; cat "$WORK/encode.err"; exit 2; }

echo "Encoded RG Connect ($(( ${#HEX} / 2 )) octets): $HEX"
echo

if "$PY" "$WORK/decode.py" "$HEX" "$RG_ID" "$SENDER" "$MESSAGE_ID"; then
    echo
    echo "Result: the independent decoder read back the RG ID $RG_ID, sender $SENDER and message ID $MESSAGE_ID, with the header and lengths as RFC 7275 section 6 describes. Local byte check only: no session and no peer. Not validated for any PE."
    exit 1
fi

echo "Result: the bytes did not decode to the chosen values. Result unreliable."
exit 2
