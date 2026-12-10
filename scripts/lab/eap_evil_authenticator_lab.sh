#!/usr/bin/env bash
# EAP evil authenticator lab (Linux only, needs root). Exchange check against a test supplicant.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- supplicant
#
#   attacker:   MACabre's evil authenticator module. It sends EAP-Request/Identity to the
#               supplicant, then an EAP-Request for EAP-TLS (type 13), and records the answers.
#   supplicant: a test supplicant (a scapy script in the receiver namespace). It answers the
#               identity request with the identity "lab-supplicant" and answers the method request
#               with its own EAP-Response of the same type. It checks no server: it is the
#               supplicant that would or would not check one in a real network.
#
# What this lab shows: that the identity request and the method request leave the attacker from
# the authenticator role, and that the supplicant's answers come back to the attacker's port.
#
# What it does NOT show: whether a real supplicant accepts an EAP-Request from a device that is not
# its authenticator, whether it validates the server certificate, or whether it sends credentials
# to the fake authenticator. That needs a real supplicant (a phone, laptop or switch port in
# supplicant mode) on a segment where the attacker can reach it, and a real server behind the
# authenticator. Relaying an exchange to a real authenticator is not tested here.
#
# Exit codes:
#   1  the supplicant answered the identity request and the method request. This is the only
#      outcome on this topology. It is "not validated" for real supplicants: it proves the exchange
#      with a test supplicant, not what a real one checks.
#   2  an answer did not arrive, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real supplicant.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/eap_evil_authenticator_lab.sh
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
SUPPLICANT_MAC="02:00:00:00:00:c1"
METHOD_TYPE=13
RUN_SECONDS=12
WORK="$(mktemp -d)"

stop_lab() {
    for ns in supplicant attacker; do
        ip netns del "$ns" 2>/dev/null || true
    done
}
cleanup() {
    stop_lab
    rm -rf "$WORK"
}
trap cleanup EXIT

stop_lab

ip netns add supplicant
ip netns add attacker
ip link add h-att type veth peer name h-sup
ip link set h-att netns attacker
ip link set h-sup netns supplicant

ip netns exec supplicant ip link set lo up
ip netns exec supplicant ip link set h-sup address "$SUPPLICANT_MAC"
ip netns exec supplicant ip link set h-sup up
ip netns exec attacker ip link set lo up
ip netns exec attacker ip link set h-att address "$ATTACKER_MAC"
ip netns exec attacker ip link set h-att up

# The test supplicant. Answers each EAP-Request from the attacker and records what it answered.
cat > "$WORK/supplicant.py" <<'EOF'
import sys, threading, time
from scapy.all import AsyncSniffer, Ether, sendp
from scapy.layers.eap import EAP, EAPOL
from scapy.packet import Raw

supplicant_mac, attacker_mac, out, run_seconds, identity = (
    sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4]), sys.argv[5],
)
ETHERTYPE_EAPOL = 0x888E
answered = {"identity": 0, "method": -1}

def answer(p):
    eap_id, eap_type = p[EAP].id, p[EAP].type
    if eap_type == 1:
        payload = identity.encode()
        answered["identity"] = 1
    else:
        payload = b""
        answered["method"] = eap_type
    frame = (
        Ether(src=supplicant_mac, dst=attacker_mac, type=ETHERTYPE_EAPOL)
        / EAPOL(version=2, type=0)
        / EAP(code=2, id=eap_id, type=eap_type)
        / Raw(load=payload)
    )
    sendp(frame, iface="h-sup", verbose=False)

def got(p):
    if p.haslayer(EAP) and p.haslayer(Ether) and p[Ether].src.lower() == attacker_mac.lower() and p[EAP].code == 1:
        answer(p)

sniffer = AsyncSniffer(iface="h-sup", prn=got, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write(f"identity_answered {answered['identity']}\n")
    fh.write(f"method_answered {answered['method']}\n")
EOF

echo "Phase 1: test supplicant listens; attacker runs the evil authenticator exchange once"
ip netns exec supplicant "$PY" "$WORK/supplicant.py" "$SUPPLICANT_MAC" "$ATTACKER_MAC" "$WORK/sup-results" \
    "$RUN_SECONDS" "lab-supplicant" >"$WORK/supplicant.out" 2>"$WORK/supplicant.err" &
SUP_PID=$!
sleep 2

ATTACK_CODE='
import threading
from macabre.attacks.eap_evil_authenticator import EapEvilAuthenticatorConfig, run_eap_evil_authenticator
stats = run_eap_evil_authenticator(
    EapEvilAuthenticatorConfig(iface="h-att", target_mac="'"$SUPPLICANT_MAC"'",
                               identity_request_id=1, method_type='"$METHOD_TYPE"', response_timeout=3.0),
    threading.Event(),
    lambda _s: None,
)
print(stats.status)
'
ATTACK_OUT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$ATTACK_CODE" 2>"$WORK/attacker.err" || echo 'error')"
echo "  attacker: $ATTACK_OUT"
wait "$SUP_PID" 2>/dev/null || true
echo

echo "Phase 2: what the test supplicant answered"
if [[ -f "$WORK/sup-results" ]]; then
    sed 's/^/  /' "$WORK/sup-results"
else
    echo "  no results file from the supplicant"
    tail -n 3 "$WORK/supplicant.err" | sed 's/^/    /'
fi
echo

IDENTITY_ANSWERED="$(awk '$1 == "identity_answered" {print $2}' "$WORK/sup-results" 2>/dev/null || echo 0)"
METHOD_ANSWERED="$(awk '$1 == "method_answered" {print $2}' "$WORK/sup-results" 2>/dev/null || echo -1)"

if [[ "${IDENTITY_ANSWERED:-0}" -lt 1 || "${METHOD_ANSWERED:--1}" != "$METHOD_TYPE" ]]; then
    echo "Exchange: the supplicant did not answer the identity and the type $METHOD_TYPE request. Result unreliable."
    exit 2
fi

echo "Result: the test supplicant answered the identity request and the type $METHOD_TYPE request from the fake authenticator. This shows the exchange works as built. The test supplicant checks no server, so whether a real supplicant accepts an authenticator it does not know is not tested here. Not validated for real supplicants."
exit 1
