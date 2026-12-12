"""MKA audit: passively watch MACsec Key Agreement (MKPDU) traffic for signs of peer impersonation and negotiation trouble.

MACsec Key Agreement (MKA, IEEE 802.1X) runs in EAPoL frames (EtherType 0x888E). Its MKPDUs are not confidentiality
protected, so an observer can read the Basic Parameter Set without the CAK. This module is an audit only. It never
builds, sends or changes an MKPDU, never derives keys, and never validates an ICV. It captures EAPoL frames on the port
under audit, reads the Basic Parameter Set, and reports four findings:

  1. duplicate_mi: one Member Identifier (MI) is advertised from two different source MACs. MKA requires each
     participant to check other participants' MKPDUs for duplicate use of its own MI.
  2. key_server_conflict: two different source MACs advertise the Key Server bit for the same CAK name (CKN) within the
     recent window.
  3. message_number_regression: the Message Number (MN) of one MI goes down between two MKPDUs from the same source.
  4. unknown_ckn: an MKPDU carries a CKN that is not on the operator's list. Checked only when the operator gives a list.

Verified from the sources used: the EAPoL EtherType 0x888E; the Basic Parameter Set fields (MKA version, Key Server
Priority, Key Server bit, MACsec Desired, MACsec capability, Actor MI, Actor MN, algorithm agility, CKN); the parameter
set type numbers of Table 11-7 (Live Peer List 1, Potential Peer List 2, SAK Use 3, Distributed SAK 4, Distributed CAK
5, KMD 6, Announcement 7, ICV Indicator 255); that MKPDUs are not confidentiality protected; that participants check
their MI for duplicate use.

NOT verified against the sources used, and marked here: the EAPoL packet type for MKA (0x05 in this module), the
MKPDU offset inside the EAPoL frame (4 octets, the EAPoL header), the octet layout of the flags octet (Key Server bit
as bit 7, MACsec Desired bit 6, capability bits 5-4, body length nibble bits 3-0, taken from a C struct in an
implementation, not from Figure 11-8), the MI length (12 octets), the MN length (4 octets), and the algorithm agility
length (4 octets). A finding is a lead for review, not a verdict.

This module does not audit SAK distribution (Distributed SAK or SAK Use parameter sets). Those layouts are not verified,
so MACsec key-rotation disruption is not covered here.

Intended only for networks you own or are explicitly authorized to audit.
"""

from __future__ import annotations

import threading
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

from scapy.all import AsyncSniffer
from scapy.packet import Packet

from macabre.attacks.common import Runner, read_interface_mac, run_command

ETHERTYPE_EAPOL = 0x888E
EAPOL_HEADER_LENGTH = 4
EAPOL_TYPE_MKA = 0x05                # NOT verified here
ETHERNET_HEADER_LENGTH = 14
MKPDU_OFFSET = ETHERNET_HEADER_LENGTH + EAPOL_HEADER_LENGTH  # MKPDU body starts after the EAPoL header
MKA_VERSION_OFFSET = 0
PRIORITY_OFFSET = 1
FLAGS_OFFSET = 2                     # NOT verified: key_server bit 7, desired bit 6, capability bits 5-4
MI_OFFSET = 4                        # NOT verified: after flags and body length octet
MI_LENGTH = 12                       # NOT verified
MN_LENGTH = 4                        # NOT verified
ALGO_LENGTH = 4                      # NOT verified
CKN_OFFSET_AFTER_ALGO = MI_OFFSET + MI_LENGTH + MN_LENGTH + ALGO_LENGTH
MN_OFFSET = MI_OFFSET + MI_LENGTH
MIN_BASIC_LENGTH = CKN_OFFSET_AFTER_ALGO + 1
BASIC_LENGTH_OFFSET = 3              # NOT verified: low byte of the body length (low nibble of flags is the high part)
BASIC_LENGTH_BASE = 4               # NOT verified: the body length counts from the octet after this one
RECENT_WINDOW = 16
DEFAULT_FILTER = f"ether proto 0x{ETHERTYPE_EAPOL:04x}"
PARAMETER_SET_TYPES = {1: "Live Peer List", 2: "Potential Peer List", 3: "MACsec SAK Use",
                       4: "Distributed SAK", 5: "Distributed CAK", 6: "KMD", 7: "Announcement", 255: "ICV Indicator"}


@dataclass(frozen=True)
class MkaBasic:
    source_mac: str
    version: int
    priority: int
    key_server: bool
    mi: str                          # hex, no separators (NOT verified length)
    mn: int
    ckn: str                         # hex (length not fixed by this module)


@dataclass(frozen=True)
class MkaFinding:
    kind: str
    ckn: str
    subject: str
    detail: str


@dataclass(frozen=True)
class MkaAuditConfig:
    iface: str                       # the port under audit
    known_ckns: tuple[str, ...] = ()  # CAK names the operator expects; empty = do not check
    dry_run: bool = False

    def __post_init__(self) -> None:
        for ckn in self.known_ckns:
            normalize_hex(ckn)


@dataclass
class MkaAuditStats:
    sensor_mac: str = ""
    frames_seen: int = 0
    findings: list[MkaFinding] = field(default_factory=list)
    status: str = ""


def normalize_hex(value: str) -> str:
    digits = value.replace(":", "").strip().lower()
    if not digits or len(digits) % 2 or any(c not in "0123456789abcdef" for c in digits):
        raise ValueError("A CKN must be hex digits, with or without colons.")
    return digits


def parse_mka(data: bytes) -> MkaBasic | None:
    """Basic Parameter Set of an MKPDU, or None for any other frame or a truncated one."""
    if len(data) < MKPDU_OFFSET + MIN_BASIC_LENGTH:
        return None
    if int.from_bytes(data[12:14], "big") != ETHERTYPE_EAPOL:
        return None
    if data[15] != EAPOL_TYPE_MKA:
        return None
    body = data[MKPDU_OFFSET:]
    flags = body[FLAGS_OFFSET]
    # The Basic Parameter Set length (NOT verified) bounds the CKN, so parameter sets that follow are not read as CKN.
    basic_end = min(len(body), BASIC_LENGTH_BASE + (((flags & 0x0F) << 8) | body[BASIC_LENGTH_OFFSET]))
    if basic_end < CKN_OFFSET_AFTER_ALGO + 1:
        return None
    return MkaBasic(
        source_mac=":".join(f"{b:02x}" for b in data[6:12]),
        version=body[MKA_VERSION_OFFSET],
        priority=body[PRIORITY_OFFSET],
        key_server=bool(flags & 0x80),
        mi=body[MI_OFFSET:MI_OFFSET + MI_LENGTH].hex(),
        mn=int.from_bytes(body[MN_OFFSET:MN_OFFSET + MN_LENGTH], "big"),
        ckn=body[CKN_OFFSET_AFTER_ALGO:basic_end].hex(),
    )


@dataclass
class MkaAuditState:
    """Keeps what has been seen and returns each new finding once."""

    known_ckns: frozenset[str] = frozenset()
    mi_sources: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    last_mn: dict[tuple[str, str], int] = field(default_factory=dict)
    key_servers: dict[str, deque] = field(default_factory=lambda: defaultdict(lambda: deque(maxlen=RECENT_WINDOW)))
    reported: set[tuple[str, str, str]] = field(default_factory=set)

    def add(self, msg: MkaBasic) -> list[MkaFinding]:
        candidates: list[MkaFinding] = []

        if self.known_ckns and msg.ckn not in self.known_ckns:
            candidates.append(MkaFinding(
                "unknown_ckn", msg.ckn, msg.source_mac,
                "MKPDU carries a CKN that is not on the operator's list",
            ))

        sources = self.mi_sources[msg.mi]
        sources.add(msg.source_mac)
        if len(sources) > 1:
            candidates.append(MkaFinding(
                "duplicate_mi", msg.ckn, msg.mi,
                f"the same MI is advertised from {len(sources)} source MACs",
            ))

        previous = self.last_mn.get((msg.source_mac, msg.mi))
        if previous is not None and msg.mn < previous:
            candidates.append(MkaFinding(
                "message_number_regression", msg.ckn, msg.mi,
                f"MN went from {previous} to {msg.mn} for one source",
            ))
        self.last_mn[(msg.source_mac, msg.mi)] = msg.mn

        if msg.key_server:
            self.key_servers[msg.ckn].append(msg.source_mac)
            distinct = set(self.key_servers[msg.ckn])
            if len(distinct) > 1:
                candidates.append(MkaFinding(
                    "key_server_conflict", msg.ckn, msg.source_mac,
                    f"{len(distinct)} source MACs advertise the Key Server bit for this CKN in the recent window",
                ))

        new = []
        for finding in candidates:
            key = (finding.kind, finding.ckn, finding.subject)
            if key not in self.reported:
                self.reported.add(key)
                new.append(finding)
        return new


def run_mka_audit(
    config: MkaAuditConfig,
    stop_event: threading.Event,
    on_progress: Callable[[MkaAuditStats], None],
    run: Runner | None = None,
    sniffer_factory: Callable[..., Any] = AsyncSniffer,
) -> MkaAuditStats:
    """Capture EAPoL frames on the port until `stop_event`, reporting each new finding once. Nothing is sent."""
    run = run or run_command

    if config.dry_run:
        stats = MkaAuditStats(
            status=f"Dry run: would capture MKA frames on {config.iface} and report findings. Nothing sent.",
        )
        on_progress(replace(stats))
        return stats

    known = frozenset(normalize_hex(c) for c in config.known_ckns)
    state = MkaAuditState(known_ckns=known)
    stats = MkaAuditStats(sensor_mac=read_interface_mac(config.iface, run))
    lock = threading.Lock()

    def on_packet(packet: Packet) -> None:
        msg = parse_mka(bytes(packet))
        if msg is None or msg.source_mac == stats.sensor_mac:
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
                f"{len(stats.findings)} finding(s) across {stats.frames_seen} MKA frame(s). Each is a lead for review, "
                "not a verdict: confirm it on the switches."
            )
        elif stats.frames_seen:
            stats.status = f"{stats.frames_seen} MKA frame(s) heard and no finding raised."
        else:
            stats.status = "No MKA frames were heard, so nothing was checked."
    return stats
