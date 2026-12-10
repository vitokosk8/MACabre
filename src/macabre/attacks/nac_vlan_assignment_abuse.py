"""NAC VLAN assignment probe: which identities does the authenticator accept, and with what outcome.

After 802.1X authentication a server can place the supplicant's port in a VLAN, through RADIUS
tunnel attributes. From a supplicant port the VLAN itself is not visible on the wire, so this
module does not claim one. It runs the authentication steps for each identity the operator
lists, and records what the authenticator sends back:

  1. EAPOL-Start, then answer the EAP-Request/Identity with the identity being tested;
  2. record the next answer: EAP-Success, EAP-Failure, or a request for an EAP method.

Each identity is a separate exchange. The VLAN each accepted identity gets is then read on the
switch (port state, the port's VLAN membership, or the authorized VLAN in its log), not here.
A group name the authenticator maps to a permissive VLAN shows up as EAP-Success with a VLAN
change. The module does not decide whether an outcome is a finding.

No credential is sent: the identity is the only field the operator chooses, and no method is
completed. Intended only for networks you own or are explicitly authorized to test.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

from scapy.all import AsyncSniffer, Ether, sendp
from scapy.layers.eap import EAP
from scapy.packet import Packet

from macabre.attacks.common import normalize_unicast_mac
from macabre.attacks.eapol_identity_spoofing import (
    EAP_REQUEST,
    EAP_TYPE_IDENTITY,
    MAX_IDENTITIES,
    MAX_IDENTITY_LENGTH,
    build_identity_response,
)
from macabre.attacks.eapol_start_flooding import build_start

EAP_CODE_SUCCESS = 3
EAP_CODE_FAILURE = 4
MAX_TIMEOUT_SECONDS = 10.0
# Time the sniffer needs to start listening before the probe frame is sent.
SNIFFER_SETTLE_SECONDS = 0.2

OUTCOME_SUCCESS = "EAP-Success"
OUTCOME_FAILURE = "EAP-Failure"
OUTCOME_NONE = "no answer"


@dataclass(frozen=True)
class NacVlanProbeConfig:
    iface: str                                   # attacker interface, on the segment with the authenticator
    source_mac: str                              # the supplicant MAC for every exchange (required)
    identities: tuple[str, ...] = ("guest",)     # identities to test, one exchange each
    response_timeout: float = 3.0                # seconds to wait for each answer
    dry_run: bool = False                        # build frames but do not send them

    def __post_init__(self) -> None:
        normalize_unicast_mac(self.source_mac)
        if not 1 <= len(self.identities) <= MAX_IDENTITIES:
            raise ValueError(f"Give between 1 and {MAX_IDENTITIES} identities.")
        for identity in self.identities:
            if not identity or len(identity.encode()) > MAX_IDENTITY_LENGTH:
                raise ValueError(f"Each identity must be 1 to {MAX_IDENTITY_LENGTH} bytes long.")
        if not 0 < self.response_timeout <= MAX_TIMEOUT_SECONDS:
            raise ValueError(f"Response timeout must be between 0 and {MAX_TIMEOUT_SECONDS:g} seconds.")


@dataclass
class NacVlanProbeStats:
    results: list[tuple[str, str]] = field(default_factory=list)  # (identity, outcome)
    status: str = ""


def is_identity_request_for(packet: Packet, source_mac: str) -> bool:
    """True for an EAP-Request/Identity addressed to `source_mac`."""
    return (
        packet.haslayer(EAP)
        and packet.haslayer(Ether)
        and packet[Ether].dst.lower() == source_mac.lower()
        and packet[EAP].code == EAP_REQUEST
        and packet[EAP].type == EAP_TYPE_IDENTITY
    )


def is_outcome_for(packet: Packet, source_mac: str) -> bool:
    """True for an answer that ends an identity exchange: EAP-Success, EAP-Failure or a method request."""
    if not (packet.haslayer(EAP) and packet.haslayer(Ether)):
        return False
    if packet[Ether].dst.lower() != source_mac.lower():
        return False
    code = packet[EAP].code
    if code in (EAP_CODE_SUCCESS, EAP_CODE_FAILURE):
        return True
    return code == EAP_REQUEST and packet[EAP].type > EAP_TYPE_IDENTITY


def outcome_of(packet: Packet) -> str:
    """Name the outcome of a packet that `is_outcome_for` accepted."""
    code = packet[EAP].code
    if code == EAP_CODE_SUCCESS:
        return OUTCOME_SUCCESS
    if code == EAP_CODE_FAILURE:
        return OUTCOME_FAILURE
    return f"method requested (EAP type {packet[EAP].type})"


def _first_match(
    iface: str,
    lfilter: Callable[[Packet], bool],
    extract: Callable[[Packet], Any],
    timeout: float,
    before: Callable[[], None] | None = None,
) -> Any | None:
    """Start sniffing, run `before` (usually a send), then return the first extracted match or None."""
    found: list[Any] = []
    sniffer = AsyncSniffer(
        iface=iface,
        promisc=True,
        lfilter=lfilter,
        prn=lambda p: found.append(extract(p)),
        store=False,
    )
    sniffer.start()
    time.sleep(SNIFFER_SETTLE_SECONDS)
    if before is not None:
        before()
    deadline = time.monotonic() + timeout
    while not found and time.monotonic() < deadline:
        time.sleep(0.05)
    sniffer.stop()
    return found[0] if found else None


def wait_for_identity_request(iface: str, source_mac: str, timeout: float, before: Callable[[], None] | None = None) -> int | None:
    """Identifier of the first EAP-Request/Identity to `source_mac`, or None on timeout."""
    return _first_match(
        iface,
        lambda p: is_identity_request_for(p, source_mac),
        lambda p: p[EAP].id,
        timeout,
        before,
    )


def wait_for_outcome(iface: str, source_mac: str, timeout: float, before: Callable[[], None] | None = None) -> str | None:
    """Outcome name of the first answer that ends the exchange, or None on timeout."""
    return _first_match(
        iface,
        lambda p: is_outcome_for(p, source_mac),
        outcome_of,
        timeout,
        before,
    )


def run_nac_vlan_probe(
    config: NacVlanProbeConfig,
    stop_event: threading.Event,
    on_progress: Callable[[NacVlanProbeStats], None],
    wait_identity: Callable[..., int | None] | None = None,
    wait_outcome: Callable[..., str | None] | None = None,
    send: Callable[..., Any] | None = None,
) -> NacVlanProbeStats:
    """Run one identity exchange per identity in `config`, unless `stop_event` is set."""
    wait_identity = wait_identity or wait_for_identity_request
    wait_outcome = wait_outcome or wait_for_outcome
    send = send or sendp

    if config.dry_run:
        names = ", ".join(config.identities)
        stats = NacVlanProbeStats(
            status=f"Dry run: would run one identity exchange per identity ({names}). Nothing sent.",
        )
        on_progress(replace(stats))
        return stats

    mac = normalize_unicast_mac(config.source_mac)
    stats = NacVlanProbeStats()
    for identity in config.identities:
        if stop_event.is_set():
            break
        send(build_start(mac), iface=config.iface, verbose=False)
        request_id = wait_identity(config.iface, mac, config.response_timeout)
        if request_id is None:
            stats.results.append((identity, OUTCOME_NONE))
            on_progress(replace(stats, results=list(stats.results)))
            continue
        response = build_identity_response(mac, request_id, identity)
        outcome = wait_outcome(
            config.iface,
            mac,
            config.response_timeout,
            before=lambda frame=response: send(frame, iface=config.iface, verbose=False),
        )
        stats.results.append((identity, outcome or OUTCOME_NONE))
        on_progress(replace(stats, results=list(stats.results)))

    accepted = [name for name, outcome in stats.results if outcome == OUTCOME_SUCCESS]
    stats.status = (
        f"Tested {len(stats.results)} identit{'y' if len(stats.results) == 1 else 'ies'}. "
        f"EAP-Success for: {', '.join(accepted) if accepted else 'none'}. "
        "Read the VLAN each one received on the switch."
    )
    on_progress(replace(stats, results=list(stats.results)))
    return stats
