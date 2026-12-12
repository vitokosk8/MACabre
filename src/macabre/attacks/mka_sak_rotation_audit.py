"""MACsec key rotation audit: passively watch Distributed SAK parameter sets for signs of rotation disruption.

MACsec Key Agreement (MKA, IEEE 802.1X) distributes a new Secure Association Key (SAK) inside an MKPDU's Distributed SAK
parameter set. The SAK is wrapped with the key encryption key, and each new key carries a Key Number (KN). This module
is an audit only. It never recovers, unwraps or derives a key, never builds an MKPDU, and never sends anything. It
reads the Distributed SAK parameter sets of MKPDUs captured on the port under audit, together with the Key Server bit
of the same MKPDU, and reports three findings:

  1. distributed_sak_from_non_key_server: a Distributed SAK is sent by a source that does not advertise the Key Server
     bit in its Basic Parameter Set.
  2. key_number_regression: a source's Key Number goes down between two Distributed SAK parameter sets.
  3. key_number_reused_with_new_sak: a Key Number seen before comes back with different wrapped SAK bytes from the same
     source for the same CAK name.

Verified from the sources used: the Distributed SAK parameter set type (4) in Table 11-7; the Key Number as a 4-octet
value; the AES key wrap of the SAK as 24 octets; the optional 8-octet MACsec Cipher Suite field for cipher suites other
than GCM-AES-128; the Distributed AN and the confidentiality offset as fields of the set; the Key Server bit as the
trigger for Key Server behaviour (from the Basic Parameter Set, checked by the MKA audit).

NOT verified against the sources used, and marked here: the order of the fields inside the Distributed SAK body (this
module reads the Distributed AN from the first octet, the Key Number from the next four, and the wrapped SAK from the
next 24), the parameter set header (type in the first octet, body length in the next two, big-endian), the body
length of the Basic Parameter Set (read from the flags octet and the next octet), and the Distributed AN width (two
low bits). The MKA audit's other unverified offsets apply too. A finding is a lead for review, not a verdict.

Intended only for networks you own or are explicitly authorized to audit.
"""

from __future__ import annotations

import threading
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

from scapy.all import AsyncSniffer
from scapy.packet import Packet

from macabre.attacks.common import Runner, read_interface_mac, run_command
from macabre.attacks.mka_audit import (
    DEFAULT_FILTER,
    MKPDU_OFFSET,
    MkaBasic,
    normalize_hex,
    parse_mka,
)

PARAMETER_SET_TYPE_DISTRIBUTED_SAK = 4   # verified (Table 11-7)
PARAMETER_SET_TYPE_ICV = 255             # verified (Table 11-7)
PARAMETER_SET_HEADER_LENGTH = 3          # NOT verified: type octet + 2-octet body length
BASIC_FLAGS_OFFSET = 2                   # NOT verified (from the MKA audit)
BASIC_LENGTH_OFFSET = 3                  # NOT verified: low nibble of flags octet + this octet
DISTRIBUTED_AN_MASK = 0x03               # NOT verified: two low bits of the first body octet
KEY_NUMBER_LENGTH = 4                    # verified (4-octet Key Number)
WRAPPED_SAK_LENGTH = 24                  # verified (AES key wrap of SAK)
DISTRIBUTED_BODY_MIN = 1 + KEY_NUMBER_LENGTH + WRAPPED_SAK_LENGTH


@dataclass(frozen=True)
class DistributedSak:
    an: int
    key_number: int
    wrapped: bytes


@dataclass(frozen=True)
class RotationFinding:
    kind: str
    ckn: str
    subject: str
    detail: str


@dataclass(frozen=True)
class SakRotationAuditConfig:
    iface: str
    known_ckns: tuple[str, ...] = ()
    dry_run: bool = False

    def __post_init__(self) -> None:
        for ckn in self.known_ckns:
            normalize_hex(ckn)


@dataclass
class SakRotationAuditStats:
    sensor_mac: str = ""
    frames_seen: int = 0
    findings: list[RotationFinding] = field(default_factory=list)
    status: str = ""


def parse_distributed_saks(data: bytes) -> list[DistributedSak]:
    """Distributed SAK parameter sets of an MKPDU, or an empty list if there are none or the frame is truncated."""
    body = data[MKPDU_OFFSET:] if len(data) > MKPDU_OFFSET else b""
    if len(body) <= BASIC_LENGTH_OFFSET:
        return []
    basic_length = ((body[BASIC_FLAGS_OFFSET] & 0x0F) << 8) | body[BASIC_LENGTH_OFFSET]
    pos = BASIC_LENGTH_OFFSET + 1 + basic_length
    found: list[DistributedSak] = []
    while pos + PARAMETER_SET_HEADER_LENGTH <= len(body):
        set_type = body[pos]
        set_length = int.from_bytes(body[pos + 1:pos + 3], "big")
        start = pos + PARAMETER_SET_HEADER_LENGTH
        if set_type == PARAMETER_SET_TYPE_ICV or set_length == 0 or start + set_length > len(body):
            break
        if set_type == PARAMETER_SET_TYPE_DISTRIBUTED_SAK and set_length >= DISTRIBUTED_BODY_MIN:
            found.append(DistributedSak(
                an=body[start] & DISTRIBUTED_AN_MASK,
                key_number=int.from_bytes(body[start + 1:start + 1 + KEY_NUMBER_LENGTH], "big"),
                wrapped=bytes(body[start + 1 + KEY_NUMBER_LENGTH:start + 1 + KEY_NUMBER_LENGTH + WRAPPED_SAK_LENGTH]),
            ))
        pos = start + set_length
    return found


def parse_rotation(data: bytes) -> tuple[MkaBasic, list[DistributedSak]] | None:
    """The Basic Parameter Set and the Distributed SAK sets of an MKPDU, or None for any other frame."""
    basic = parse_mka(data)
    if basic is None:
        return None
    return basic, parse_distributed_saks(data)


@dataclass
class SakRotationState:
    """Keeps what has been seen and returns each new finding once."""

    known_ckns: frozenset[str] = frozenset()
    last_kn: dict[tuple[str, str], int] = field(default_factory=dict)
    seen_wrapped: dict[tuple[str, str, int], bytes] = field(default_factory=dict)
    reported: set[tuple[str, str, str]] = field(default_factory=set)

    def add(self, basic: MkaBasic, saks: list[DistributedSak]) -> list[RotationFinding]:
        candidates: list[RotationFinding] = []
        for sak in saks:
            key = (basic.source_mac, basic.ckn)
            if not basic.key_server:
                candidates.append(RotationFinding(
                    "distributed_sak_from_non_key_server", basic.ckn, basic.source_mac,
                    "Distributed SAK sent by a source that does not advertise the Key Server bit",
                ))
            previous = self.last_kn.get(key)
            if previous is not None and sak.key_number < previous:
                candidates.append(RotationFinding(
                    "key_number_regression", basic.ckn, basic.source_mac,
                    f"Key Number went from {previous} to {sak.key_number} for one source",
                ))
            self.last_kn[key] = sak.key_number if previous is None else max(previous, sak.key_number)
            seen_key = (basic.source_mac, basic.ckn, sak.key_number)
            old = self.seen_wrapped.get(seen_key)
            if old is not None and old != sak.wrapped:
                candidates.append(RotationFinding(
                    "key_number_reused_with_new_sak", basic.ckn, basic.source_mac,
                    f"Key Number {sak.key_number} came back with different wrapped SAK bytes",
                ))
            self.seen_wrapped.setdefault(seen_key, sak.wrapped)

        if self.known_ckns and basic.ckn not in self.known_ckns and saks:
            candidates.append(RotationFinding(
                "unknown_ckn", basic.ckn, basic.source_mac,
                "Distributed SAK under a CAK name that is not on the operator's list",
            ))

        new = []
        for finding in candidates:
            k = (finding.kind, finding.ckn, finding.subject)
            if k not in self.reported:
                self.reported.add(k)
                new.append(finding)
        return new


def run_sak_rotation_audit(
    config: SakRotationAuditConfig,
    stop_event: threading.Event,
    on_progress: Callable[[SakRotationAuditStats], None],
    run: Runner | None = None,
    sniffer_factory: Callable[..., Any] = AsyncSniffer,
) -> SakRotationAuditStats:
    """Capture MKA frames on the port until `stop_event`, reporting each new finding once. Nothing is sent."""
    run = run or run_command

    if config.dry_run:
        stats = SakRotationAuditStats(
            status=f"Dry run: would capture MKA frames on {config.iface} and report key-rotation findings. Nothing sent.",
        )
        on_progress(replace(stats))
        return stats

    known = frozenset(normalize_hex(c) for c in config.known_ckns)
    state = SakRotationState(known_ckns=known)
    stats = SakRotationAuditStats(sensor_mac=read_interface_mac(config.iface, run))
    lock = threading.Lock()

    def on_packet(packet: Packet) -> None:
        parsed = parse_rotation(bytes(packet))
        if parsed is None:
            return
        basic, saks = parsed
        if basic.source_mac == stats.sensor_mac:
            return
        with lock:
            stats.frames_seen += 1
            stats.findings.extend(state.add(basic, saks))
            snapshot = replace(stats, findings=list(stats.findings))
        on_progress(snapshot)

    sniffer = sniffer_factory(iface=config.iface, store=False, prn=on_packet, filter=DEFAULT_FILTER)
    sniffer.start()
    try:
        stop_event.wait()
    finally:
        sniffer.stop()

    with lock:
        if stats.findings:
            stats.status = (
                f"{len(stats.findings)} finding(s) across {stats.frames_seen} MKA frame(s). Each is a lead for review, "
                "not a verdict: confirm it on the switches."
            )
        elif stats.frames_seen:
            stats.status = f"{stats.frames_seen} MKA frame(s) heard and no key-rotation finding raised."
        else:
            stats.status = "No MKA frames were heard, so nothing was checked."
    return stats
