#!/usr/bin/env bash
# NAC VLAN assignment probe lab (Linux only, needs root). Exchange check against a test authenticator.
#
# Topology, a direct veth link:
#
#   attacker --(veth)-- authenticator
#
#   attacker:      MACabre's NAC VLAN probe. For each identity it runs one exchange: EAPOL-Start,
#                  the identity answer, then it records the outcome.
#   authenticator: a test authenticator (a scapy script in its namespace). Its policy is fixed:
#                    guest       -> EAP-Success
#                    contractor  -> EAP-Failure
#                    any other   -> EAP-Request for EAP-TLS (type 13)
#                  It assigns no VLAN and runs no RADIUS server. The policy stands in for the
#                  server's answer so the probe's outcome handling can be checked.
#
# What this lab shows: that one exchange per identity reaches the authenticator, and that the
# probe records the three outcomes the policy produces.
#
# What it does NOT show: any VLAN. The VLAN an identity receives is set by the server through
# RADIUS and enforced by the switch port; it must be read on a switch with 802.1X enabled and a
# RADIUS server behind it. No switch or server is used here.
#
# Exit codes:
#   1  the probe recorded EAP-Success for guest, EAP-Failure for contractor and a type 13 request
#      for staff. This is the only outcome on this topology. "Not validated" for any real
#      authenticator: it proves the exchange works with a test policy, not what a real server does.
#   2  an expected outcome is missing, or a required tool is missing. The result is unreliable.
#   0  is never produced here; it is reserved for a run against a real switch and server.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/nac_vlan_assignment_abuse_lab.sh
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
SUPPLICANT_MAC="02:00:00:00:00:e0"
AUTHENTICATOR_MAC="02:00:00:00:00:e1"
IDENTITIES="guest contractor staff"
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
ip link add h-auth type veth peer name h-att
ip link set h-auth netns authenticator
ip link set h-att netns attacker

ip netns exec authenticator ip link set lo up
ip netns exec authenticator ip link set h-auth address "$AUTHENTICATOR_MAC"
ip netns exec authenticator ip link set h-auth up
ip netns exec attacker ip link set lo up
ip netns exec attacker ip link set h-att address "$SUPPLICANT_MAC"
ip netns exec attacker ip link set h-att up

# The test authenticator. Answers each EAPOL-Start with an identity request, then answers the
# identity with the outcome its fixed policy gives.
cat > "$WORK/authenticator.py" <<'EOF'
import sys, time
from scapy.all import AsyncSniffer, Ether, sendp
from scapy.layers.eap import EAP, EAPOL

auth_mac, supp_mac, out, run_seconds = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
ETHERTYPE_EAPOL = 0x888E
EAP_REQUEST, EAP_RESPONSE, EAP_SUCCESS, EAP_FAILURE = 1, 2, 3, 4
EAP_TYPE_IDENTITY, EAP_TYPE_TLS = 1, 13
POLICY = {"guest": EAP_SUCCESS, "contractor": EAP_FAILURE}  # any other identity gets a type 13 request
state = {"id": 0}
log = []

def frame(eap_frame):
    return Ether(src=auth_mac, dst=supp_mac, type=ETHERTYPE_EAPOL) / EAPOL(version=2, type=0) / eap_frame

def got(p):
    if not (p.haslayer(Ether) and p.haslayer(EAPOL)) or p[Ether].src.lower() != supp_mac.lower():
        return
    if p[EAPOL].type == 1:  # EAPOL-Start: open a new exchange with an identity request
        state["id"] = (state["id"] + 1) & 0xFF
        sendp(frame(EAP(code=EAP_REQUEST, id=state["id"], type=EAP_TYPE_IDENTITY)), iface="h-auth", verbose=False)
    elif p.haslayer(EAP) and p[EAP].code == EAP_RESPONSE and p[EAP].type == EAP_TYPE_IDENTITY:
        identity = bytes(p[EAP])[5:].decode("utf-8", "replace")
        code = POLICY.get(identity)
        if code is None:
            sendp(frame(EAP(code=EAP_REQUEST, id=(p[EAP].id + 1) & 0xFF, type=EAP_TYPE_TLS)), iface="h-auth", verbose=False)
            log.append(f"{identity} method-requested")
        else:
            sendp(frame(EAP(code=code, id=p[EAP].id)), iface="h-auth", verbose=False)
            log.append(f"{identity} {'success' if code == EAP_SUCCESS else 'failure'}")

sniffer = AsyncSniffer(iface="h-auth", prn=got, store=False)
sniffer.start()
time.sleep(run_seconds)
sniffer.stop()
with open(out, "w") as fh:
    fh.write("\n".join(log) + "\n")
EOF

echo "Phase 1: test authenticator listens; attacker probes each identity once"
ip netns exec authenticator "$PY" "$WORK/authenticator.py" "$AUTHENTICATOR_MAC" "$SUPPLICANT_MAC" \
    "$WORK/auth-log" "$RUN_SECONDS" >"$WORK/authenticator.out" 2>"$WORK/authenticator.err" &
AUTH_PID=$!
sleep 2

# The probe runs three exchanges, one per identity, and prints each outcome.
PROBE_CODE='
import threading
from macabre.attacks.nac_vlan_assignment_abuse import NacVlanProbeConfig, run_nac_vlan_probe
stats = run_nac_vlan_probe(
    NacVlanProbeConfig(iface="h-att", source_mac="'"$SUPPLICANT_MAC"'",
                       identities=("guest", "contractor", "staff"), response_timeout=3.0),
    threading.Event(),
    lambda _s: None,
)
for name, outcome in stats.results:
    print(f"{name} {outcome}")
'
PROBE_OUT="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$PROBE_CODE" 2>"$WORK/attacker.err" || echo 'error')"
wait "$AUTH_PID" 2>/dev/null || true
echo

echo "Phase 2: what the probe recorded"
echo "$PROBE_OUT" | sed 's/^/  attacker: /'
echo "Phase 2: what the test authenticator sent"
if [[ -f "$WORK/auth-log" ]]; then
    sed 's/^/  authenticator: /' "$WORK/auth-log"
else
    echo "  no log from the authenticator"
    tail -n 3 "$WORK/authenticator.err" | sed 's/^/    /'
fi
echo

EXPECTED_OK=1
grep -Fxq "guest EAP-Success" <<<"$PROBE_OUT" || EXPECTED_OK=0
grep -Fxq "contractor EAP-Failure" <<<"$PROBE_OUT" || EXPECTED_OK=0
grep -Fxq "staff method requested (EAP type 13)" <<<"$PROBE_OUT" || EXPECTED_OK=0

if [[ "$EXPECTED_OK" -ne 1 ]]; then
    echo "Exchange: one of the three expected outcomes is missing. Result unreliable."
    exit 2
fi

echo "Result: the probe recorded EAP-Success for guest, EAP-Failure for contractor and a type 13 request for staff. This shows the exchange and the outcome handling work with a test policy. No VLAN is observed here: the VLAN comes from the server and the switch port, and needs a switch with 802.1X and RADIUS. Not validated for any real authenticator."
exit 1
