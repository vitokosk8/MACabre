"""PTP grandmaster change audit: passively watch Announce messages for grandmaster selection changes.

PTP (IEEE 1588) chooses the grandmaster clock of a domain with the Best Master Clock Algorithm, from the qualities
advertised in Announce messages. Announce is how the current grandmaster is identified, so a clock that advertises a
better quality than the current grandmaster can take over the domain's time. This module is an audit only. It never
builds, sends or changes an Announce, and it never claims to be a grandmaster. It captures Announce messages on the
port under audit and reports three findings:

  1. better_grandmaster_claim: an Announce from a different clock advertises a quality that sorts before the current
     grandmaster's quality, so it would win the selection. The current grandmaster is then the new clock.
  2. unlisted_grandmaster: an Announce comes from a clock identity that is not on the operator's list of expected
     grandmasters. Checked only when the operator gives a list.
  3. quality_tie_with_different_identity: two clocks advertise the same quality, so the tie is broken by identity.

The quality order follows the BMCA fields, lower is better: grandmasterPriority1, clockClass, clockAccuracy,
offsetScaledLogVariance, grandmasterPriority2, then grandmasterIdentity.

Verified from the sources used: the Announce field set and its order (originTimestamp, currentUtcOffset,
grandmasterPriority1, grandmasterClockQuality with clockClass, clockAccuracy and offsetScaledLogVariance,
grandmasterPriority2, grandmasterIdentity as a MAC-based identity, stepsRemoved, timeSource); the common header of 34
octets; the gPTP EtherType 0x88F7; that Announce identifies the current grandmaster.

NOT verified against the sources used, and marked here: the Announce message type value (0xB, from the IEEE 1588
message table, not checked in this session), the reserved octet after currentUtcOffset, the grandmasterIdentity length
(8 octets), and the stepsRemoved and timeSource widths. The module reads the body from octet 34 with these widths.
The 802.1AS profile carries a different Announce body (it adds a parent port identity), so this module does not read
802.1AS Announce messages. A finding is a lead for review, not a verdict.

Intended only for networks you own or are explicitly authorized to audit.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

from scapy.all import AsyncSniffer
from scapy.packet import Packet

from macabre.attacks.common import Runner, read_interface_mac, run_command

ETHERTYPE_PTP = 0x88F7
ETHERNET_HEADER_LENGTH = 14
PTP_HEADER_LENGTH = 34
MSG_ANNOUNCE = 0xB                # NOT verified here (IEEE 1588 table)
ANNOUNCE_BODY_LENGTH = 30         # 10 + 2 + 1 + 1 + 4 + 1 + 8 + 2 + 1 (NOT verified in total)
DEFAULT_FILTER = f"ether proto 0x{ETHERTYPE_PTP:04x}"
IDENTITY_LENGTH = 8               # NOT verified here


@dataclass(frozen=True)
class Announce:
    domain: int
    identity: str                  # grandmasterIdentity, hex
    priority1: int
    clock_class: int
    clock_accuracy: int
    variance: int
    priority2: int

    @property
    def quality(self) -> tuple[int, int, int, int, int, str]:
        """Sort key: lower is better, in the BMCA order."""
        return (self.priority1, self.clock_class, self.clock_accuracy, self.variance, self.priority2, self.identity)

    @property
    def tie_key(self) -> tuple[int, int, int, int, int]:
        return self.quality[:5]


@dataclass(frozen=True)
class GrandmasterFinding:
    kind: str
    domain: int
    identity: str
    detail: str


@dataclass(frozen=True)
class GrandmasterAuditConfig:
    iface: str
    known_grandmasters: tuple[str, ...] = ()  # identities expected to be grandmasters; empty = do not check
    dry_run: bool = False

    def __post_init__(self) -> None:
        for identity in self.known_grandmasters:
            normalize_identity(identity)


@dataclass
class GrandmasterAuditStats:
    sensor_mac: str = ""
    frames_seen: int = 0
    findings: list[GrandmasterFinding] = field(default_factory=list)
    status: str = ""


def normalize_identity(value: str) -> str:
    digits = value.replace(":", "").strip().lower()
    if len(digits) != IDENTITY_LENGTH * 2 or any(c not in "0123456789abcdef" for c in digits):
        raise ValueError("A grandmaster identity is 8 octets, written as 16 hex digits, with or without colons.")
    return digits


def parse_announce(data: bytes) -> Announce | None:
    """An Announce for an Announce frame, or None for any other frame or a truncated one."""
    if len(data) < ETHERNET_HEADER_LENGTH + PTP_HEADER_LENGTH + ANNOUNCE_BODY_LENGTH:
        return None
    if int.from_bytes(data[12:14], "big") != ETHERTYPE_PTP:
        return None
    header = data[ETHERNET_HEADER_LENGTH:ETHERNET_HEADER_LENGTH + PTP_HEADER_LENGTH]
    if header[0] & 0x0F != MSG_ANNOUNCE:
        return None
    body = data[ETHERNET_HEADER_LENGTH + PTP_HEADER_LENGTH:]
    # Body offsets: originTimestamp 0-9, currentUtcOffset 10-11, reserved 12, priority1 13, clock quality 14-17,
    # priority2 18, identity 19-26, stepsRemoved 27-28, timeSource 29.
    return Announce(
        domain=header[4],
        identity=body[19:19 + IDENTITY_LENGTH].hex(),
        priority1=body[13],
        clock_class=body[14],
        clock_accuracy=body[15],
        variance=int.from_bytes(body[16:18], "big"),
        priority2=body[18],
    )


@dataclass
class GrandmasterState:
    """Keeps the grandmaster of record per domain and returns each new finding once."""

    known: frozenset[str] = frozenset()
    record: dict[int, Announce] = field(default_factory=dict)
    reported: set[tuple[str, int, str]] = field(default_factory=set)

    def add(self, msg: Announce) -> list[GrandmasterFinding]:
        candidates: list[GrandmasterFinding] = []
        current = self.record.get(msg.domain)

        if self.known and msg.identity not in self.known:
            candidates.append(GrandmasterFinding(
                "unlisted_grandmaster", msg.domain, msg.identity,
                "Announce from a clock identity that is not on the operator's list of grandmasters",
            ))

        if current is None or current.identity == msg.identity:
            self.record[msg.domain] = msg
        elif msg.quality < current.quality:
            candidates.append(GrandmasterFinding(
                "better_grandmaster_claim", msg.domain, msg.identity,
                f"advertises a better quality than the current grandmaster {current.identity}",
            ))
            self.record[msg.domain] = msg
        elif msg.tie_key == current.tie_key:
            candidates.append(GrandmasterFinding(
                "quality_tie_with_different_identity", msg.domain, msg.identity,
                f"ties the current grandmaster {current.identity}; identity breaks the tie",
            ))

        new = []
        for finding in candidates:
            key = (finding.kind, finding.domain, finding.identity)
            if key not in self.reported:
                self.reported.add(key)
                new.append(finding)
        return new


def run_grandmaster_audit(
    config: GrandmasterAuditConfig,
    stop_event: threading.Event,
    on_progress: Callable[[GrandmasterAuditStats], None],
    run: Runner | None = None,
    sniffer_factory: Callable[..., Any] = AsyncSniffer,
) -> GrandmasterAuditStats:
    """Capture Announce messages on the port until `stop_event`, reporting each new finding once. Nothing is sent."""
    run = run or run_command

    if config.dry_run:
        stats = GrandmasterAuditStats(
            status=f"Dry run: would capture PTP Announce messages on {config.iface} and report findings. Nothing sent.",
        )
        on_progress(replace(stats))
        return stats

    known = frozenset(normalize_identity(i) for i in config.known_grandmasters)
    state = GrandmasterState(known=known)
    stats = GrandmasterAuditStats(sensor_mac=read_interface_mac(config.iface, run))
    lock = threading.Lock()

    def on_packet(packet: Packet) -> None:
        msg = parse_announce(bytes(packet))
        if msg is None:
            return
        with lock:
            stats.frames_seen += 1
            stats.findings.extend(state.add(msg))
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
                f"{len(stats.findings)} finding(s) across {stats.frames_seen} Announce frame(s). Each is a lead for "
                "review, not a verdict: confirm it on the devices."
            )
        elif stats.frames_seen:
            stats.status = f"{stats.frames_seen} Announce frame(s) heard and no grandmaster finding raised."
        else:
            stats.status = "No Announce frames were heard, so nothing was checked."
    return stats
