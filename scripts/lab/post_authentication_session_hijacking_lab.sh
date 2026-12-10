#!/usr/bin/env bash
# Post-authentication session takeover lab (Linux only, needs root). MAC-learning check on a bridge.
#
# Topology: one bridge acting as the switch, with three ports:
#
#   victim ----(p-victim)  switch  (p-att)---- attacker
#                          bridge br0
#                          (p-recv)---- receiver
#
#   victim:   the authorized host, 10.90.0.10. It sends one frame so the switch learns its MAC on
#             the victim port. Then its link goes down: the host "goes quiet".
#   attacker: MACabre's session takeover module. It announces the victim's MAC and IP from the
#             attacker port (gratuitous ARP with the victim's identity).
#   receiver: a host that receives the announcements, for the record.
#
# What this lab shows: that after the takeover the switch's MAC table moves the victim's MAC from
# the victim port to the attacker port. That is the mechanism the takeover relies on.
#
# What it does NOT show: 802.1X. A Linux bridge has no port authorization, so nothing here shows
# that the port stays authorized after the takeover, or that a real authenticator or switch
# accepts the new port. That needs a switch with 802.1X and MAC authentication enabled, a real
# supplicant that goes quiet, and the port's authorization state read before and after.
#
# Exit codes:
#   1  the switch learned the victim MAC on the attacker port after the takeover (it was on the
#      victim port before). This is the only outcome on this topology; it is "not validated" for
#      a real authorized port.
#   2  the setup or the takeover did not produce the MAC move, or a required tool is missing.
#   0  is never produced here; it is reserved for a run against a real switch and supplicant.
#
# Nothing here touches the host's real network interfaces.
#
# Usage:
#   sudo scripts/lab/post_authentication_session_hijacking_lab.sh
#
# Requirements: iproute2 (ip and bridge) and the project virtualenv (.venv). Override the
# interpreter with PYTHON=/path/to/python.

set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "This lab needs root: run it with sudo." >&2
    exit 1
fi
for tool in ip bridge ping; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Missing required tool: $tool" >&2
        exit 2
    fi
done

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
VICTIM_MAC="02:00:00:00:00:f0"
VICTIM_IP="10.90.0.10"
RECEIVER_IP="10.90.0.20"
TAKEOVER_COUNT=3
TAKEOVER_INTERVAL=0.3

stop_lab() {
    for ns in victim attacker receiver switch; do
        ip netns del "$ns" 2>/dev/null || true
    done
}
cleanup() {
    stop_lab
}
trap cleanup EXIT

stop_lab

for ns in switch victim attacker receiver; do
    ip netns add "$ns"
    ip netns exec "$ns" ip link set lo up
done

# Three veth links: one end in the host's end node, the other enslaved to the bridge in the switch.
link() {
    local node="$1" node_if="$2" port="$3"
    ip link add "$node_if" type veth peer name "$port"
    ip link set "$node_if" netns "$node"
    ip link set "$port" netns switch
    ip netns exec switch ip link set "$port" master br0
    ip netns exec switch ip link set "$port" up
}

ip netns exec switch ip link add br0 type bridge
ip netns exec switch ip link set br0 up
link victim v-victim p-victim
link attacker a-att p-att
link receiver r-recv p-recv

ip netns exec victim ip link set v-victim address "$VICTIM_MAC"
ip netns exec victim ip addr add "$VICTIM_IP/24" dev v-victim
ip netns exec victim ip link set v-victim up
ip netns exec attacker ip link set a-att up
ip netns exec receiver ip addr add "$RECEIVER_IP/24" dev r-recv
ip netns exec receiver ip link set r-recv up

fdb_port() {
    # The port the switch currently has the victim MAC on, or empty if it is not learned.
    ip netns exec switch bridge fdb show br br0 | awk -v mac="$VICTIM_MAC" '$1 == mac && /dev/ { for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i+1); exit } }'
}

echo "Phase 1: the authorized host sends a frame, so the switch learns its MAC on its port"
if ! ip netns exec victim ping -c 2 -W 2 "$RECEIVER_IP" >/dev/null 2>&1; then
    echo "Setup: the authorized host could not reach the receiver. Result unreliable."
    exit 2
fi
BEFORE="$(fdb_port)"
echo "  switch learned $VICTIM_MAC on: ${BEFORE:-nothing}"
if [[ "$BEFORE" != "p-victim" ]]; then
    echo "Setup: the switch did not learn the victim MAC on the victim port. Result unreliable."
    exit 2
fi

echo "Phase 2: the authorized host goes quiet"
ip netns exec victim ip link set v-victim down
sleep 1

echo "Phase 3: the attacker announces the victim's MAC and IP from its port"
TAKEOVER_CODE='
import threading
from macabre.attacks.post_authentication_session_hijacking import SessionTakeoverConfig, run_session_takeover
stats = run_session_takeover(
    SessionTakeoverConfig(iface="a-att", victim_mac="'"$VICTIM_MAC"'", victim_ip="'"$VICTIM_IP"'",
                          count='"$TAKEOVER_COUNT"', interval='"$TAKEOVER_INTERVAL"'),
    threading.Event(),
    lambda _s: None,
)
print(stats.frames)
'
FRAMES="$(ip netns exec attacker env PYTHONPATH="$ROOT/src" "$PY" -c "$TAKEOVER_CODE" 2>/dev/null || echo 0)"
echo "  announcements sent: $FRAMES"
sleep 1

AFTER="$(fdb_port)"
echo "Phase 4: what the switch learned after the takeover"
echo "  switch learned $VICTIM_MAC on: ${AFTER:-nothing}"
echo

if [[ "$FRAMES" -lt "$TAKEOVER_COUNT" ]]; then
    echo "Takeover: the attacker sent fewer announcements than requested. Result unreliable."
    exit 2
fi
if [[ "$AFTER" != "p-att" ]]; then
    echo "Takeover: the switch did not move the victim MAC to the attacker port. Result unreliable."
    exit 2
fi

echo "Result: after the victim went quiet, the switch learned the victim MAC on the attacker port instead of the victim port. This shows the MAC move the takeover relies on. Nothing here tests 802.1X, port authorization or a real switch. Not validated for an authorized port."
exit 1
