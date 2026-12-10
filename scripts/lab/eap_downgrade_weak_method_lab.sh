#!/usr/bin/env bash
# EAP downgrade lab (Linux only, needs root). Exchange check against a test authenticator.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- authenticator
#
#   attacker:      MACabre's EAP downgrade module. It sends EAPOL-Start, answers the identity
#                  request with "lab-user", then answers the method proposal with a Nak that
#                  proposes EAP-MD5 (type 4).
#   authenticator: a test authenticator (a scapy script in the receiver namespace). It answers
#                  EAPOL-Start with EAP-Request/Identity, then proposes EAP-TLS (type 13), and
#                  repeats each request once a second until it gets the matching answer, as a
#                  real authenticator does. It is NOT a RADIUS server and makes no authentication
#                  decision.
#
# What this lab shows: that the identity answer and the Nak travel the exchange as the module
# builds them, and that the test authenticator receives the proposed legacy method in the Nak.
#
# What it does NOT show: whether a real authenticator or RADIUS server accepts a Nak for EAP-MD5,
# whether it then sends an MD5 challenge, or whether it logs the method. That needs a real 802.1X
# authenticator and server, with the attacker on the port under test.
#
# Exit codes:
#   1  the identity answer and the Nak proposing EAP-MD5 were both received by the test
#      authenticator. This is the only outcome on this topology. It is "not validated" for server
#      acceptance: it proves the exchange, not a downgrade.
#   2  an answer did not arrive, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real authenticator and server.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/eap_downgrade_weak_method_lab.sh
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
ATTACKER_MAC="02:00:00:00:00:b0"
AUTH_MAC="02:00:00:00:00:b1"
IDENTITY="lab-user"
DESIRED_METHOD=4
RUN_SECONDS=15
WORK="$(mktemp -d)"

stop_lab() {
    for ns in authenticator attacker; do
        ip netns del "$ns" 2>/dev/null || true
    done
}
cleanup() {
    stop_lab
    rm -rf "$WORK"
}
trap cleanup EXIT

stop_lab

ip netns add authenticator
ip netns add attacker
ip link add h-att type veth peer name h-auth
ip link set h-att netns attacker
ip link set h-auth netns authenticator

ip netns exec authenticator ip link set lo up
ip netns exec authenticator ip link set h-auth address "$AUTH_MAC"
ip netns exec authenticator ip link set h-auth up
ip netns exec attacker ip link set lo up
ip netns exec attacker ip link set h-att address "$ATTACKER_MAC"
ip netns exec attacker ip link set h-att up

# The test authenticator. Sends requests to the supplicant and records the answers it gets back.
cat > "$WORK/authenticator.py" <<'EOF'
import sys, threading, time
from scapy.all import AsyncSniffer, Ether, sendp
from scapy.layers.eap import EAP, EAPOL
from scapy.packet import Raw

supplicant, out, run_seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
ETHERTYPE_EAPOL = 0x888E
PAE = "01:80:c2:00:00:03"
identity_answer = []
nak_answer = []
started = threading.Event()

def request(eap_id, eap_type):
    return Ether(src=AUTH_MAC, dst=supplicant, type=ETHERTYPE_EAPOL) / EAPOL(version=2, type=0) / EAP(code=1, id=eap_id, type=eap_type)

AUTH_MAC = sys.argv[4]

def got(p):
    if not (p.haslayer(EAPOL) and p.haslayer(EAP)) or p[Ether].src.lower() != supplicant.lower():
        return
    if p[EAPOL].type == 1:
        started.set()
    if p[EAP].code == 2 and p[EAP].type == 1:
        identity_answer.append(p[EAP].id)
    if p[EAP].code == 2 and p[EAP].type == 3:
        # The Nak data is the byte after the 5-byte EAP header (code, id, length, type).
        nak_answer.append(bytes(p[EAP])[5:])

sniffer = AsyncSniffer(iface="h-auth", prn=got, store=False)
sniffer.start()
deadline = time.monotonic() + run_seconds
identity_id, method_id = 7, 9
while time.monotonic() < deadline and not nak_answer:
    if not identity_answer:
        if started.is_set():
            sendp(request(identity_id, 1), iface="h-auth", verbose=False)
    else:
        sendp(request(method_id, 13), iface="h-auth", verbose=False)
    time.sleep(1.0)
sniffer.stop()
with open(out, "w") as fh:
    fh.write(f"identity_answers {len(identity_answer)}\n")
    fh.write(f"nak_answers {len(nak_answer)}\n")
    fh.write(f"nak_method {nak_answer[0][0] if nak_answer and nak_answer[0] else -1}\n")
EOF

echo "Phase 1: test authenticator listens; attacker runs the downgrade exchange once"
ip netns exec authenticator "$PY" "$WORK/authenticator.py" "$ATTACKER_MAC" "$WORK/auth-results" "$RUN_SECONDS" "$AUTH_MAC" \
    >"$WORK/authenticator.out" 2>"$WORK/authenticator.err" &
AUTH_PID=$!
sleep 2

ATTACK_CODE='
import threading
from macabre.attacks.eap_downgrade_weak_method import EapDowngradeConfig, run_eap_downgrade
stats = run_eap_downgrade(
    EapDowngradeConfig(iface="h-att", source_mac="'"$ATTACKER_MAC"'", identity="'"$IDENTITY"'",
                       desired_method='"$DESIRED_METHOD"', response_timeout=3.0),
    threading.Event(),
    lambda _s: None,
)
print(stats.status)
'
ATTACK_OUT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$ATTACK_CODE" 2>"$WORK/attacker.err" || echo 'error')"
echo "  attacker: $ATTACK_OUT"
wait "$AUTH_PID" 2>/dev/null || true
echo

echo "Phase 2: what the test authenticator received"
if [[ -f "$WORK/auth-results" ]]; then
    sed 's/^/  /' "$WORK/auth-results"
else
    echo "  no results file from the authenticator"
    tail -n 3 "$WORK/authenticator.err" | sed 's/^/    /'
fi
echo

IDENTITY_ANSWERS="$(awk '$1 == "identity_answers" {print $2}' "$WORK/auth-results" 2>/dev/null || echo 0)"
NAK_METHOD="$(awk '$1 == "nak_method" {print $2}' "$WORK/auth-results" 2>/dev/null || echo -1)"

if [[ "${IDENTITY_ANSWERS:-0}" -lt 1 || "${NAK_METHOD:--1}" != "$DESIRED_METHOD" ]]; then
    echo "Exchange: the identity answer or the Nak for method $DESIRED_METHOD did not reach the test authenticator. Result unreliable."
    exit 2
fi

echo "Result: the identity answer and a Nak proposing EAP type $DESIRED_METHOD (MD5) reached the test authenticator. This shows the exchange works as built. The test authenticator is not a server and made no decision, so whether a real authenticator or RADIUS server accepts the downgrade is not tested here. Not validated for server acceptance."
exit 1
