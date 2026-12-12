"""802.1AS gPTP manipulation audit: listen for gPTP traffic and report signs of time-sync manipulation.

Generalized Precision Time Protocol (IEEE 802.1AS, a profile of IEEE 1588) synchronizes clocks on time-sensitive
networks. Its messages are not authenticated in the base profile, so a port that sends time-sync traffic it should not
send can move the clocks of the devices behind it. This module is an audit only. It never builds, sends or changes a
gPTP frame: it captures frames on the port under audit, parses the common header and the Follow_Up rate offset, and
reports four findings:

  1. competing_sync_sources: more than one source port sends Sync in the same domain.
  2. orphan_follow_up: a Follow_Up arrives from a source port with no Sync of the same sequence ID in the recent window.
  3. unexpected_pdelay_responder: a Pdelay_Resp or Pdelay_Resp_Follow_Up comes from a source port that is not in the
     list of known peers. Checked only when the operator gives a list.
  4. rate_offset_out_of_bounds: the cumulative rate offset in a Follow_Up's organization TLV is further from zero than
     the configured limit, in parts per million.

Verified from the sources used earlier: the PTP common header layout (34 octets: transportSpecific and messageType in
the first octet, versionPTP, messageLength, domain, flagField, correctionField, sourcePortIdentity, sequenceId,
controlField, logMessageInterval), the Sync (0) and Follow_Up (8) message types, the gPTP EtherType 0x88F7, the peer
delay destination 01-80-C2-00-00-0E, the Follow_Up organization TLV with organization 00-80-C2 and subtype 1, and the
scale of 2^41 units for the cumulative scaled rate offset.

NOT verified against the sources used, and marked here: the Pdelay_Req (2), Pdelay_Resp (3) and
Pdelay_Resp_Follow_Up (0xA) message type numbers (from the IEEE 1588 table, not checked in this session), the TLV type
0x0003, the length of the sourcePortIdentity (10 octets as written), the rate offset field position inside the TLV,
and the conversion of the rate offset to parts per million. A finding is a lead for review, not a verdict: confirm it
on the device before acting.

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

ETHERTYPE_PTP = 0x88F7
ETHERNET_HEADER_LENGTH = 14
PTP_HEADER_LENGTH = 34
MSG_SYNC = 0x0                       # verified in the sources used
MSG_PDELAY_REQ = 0x2                 # NOT verified here (IEEE 1588 table)
MSG_PDELAY_RESP = 0x3                # NOT verified here (IEEE 1588 table)
MSG_FOLLOW_UP = 0x8                  # verified in the sources used
MSG_PDELAY_RESP_FOLLOW_UP = 0xA      # NOT verified here (IEEE 1588 table)
PDELAY_MESSAGES = (MSG_PDELAY_RESP, MSG_PDELAY_RESP_FOLLOW_UP)
ORIGIN_TIMESTAMP_LENGTH = 10
TLV_OFFSET = ETHERNET_HEADER_LENGTH + PTP_HEADER_LENGTH + ORIGIN_TIMESTAMP_LENGTH
TLV_TYPE_ORGANIZATION = 0x0003       # NOT verified here
ORGANIZATION_IEEE_802_1 = bytes.fromhex("0080c2")  # verified in the sources used
FOLLOW_UP_SUBTYPE = bytes.fromhex("000001")  # subtype 1 (verified); three octets wide here (NOT verified)
RATE_OFFSET_SCALE = 2 ** 41          # verified in the sources used; conversion to ppm NOT verified
SOURCE_LENGTH = 10                   # sourcePortIdentity as written (NOT verified)
RECENT_SYNC_WINDOW = 8
DEFAULT_MAX_RATE_PPM = 100.0
DEFAULT_FILTER = f"ether proto 0x{ETHERTYPE_PTP:04x}"


@dataclass(frozen=True)
class GptpMessage:
    source_mac: str
    msg_type: int
    domain: int
    source: str                      # sourcePortIdentity as hex, no separators
    sequence: int
    rate_ppm: float | None = None    # Follow_Up only, when the organization TLV is present


@dataclass(frozen=True)
class GptpFinding:
    kind: str
    domain: int
    source: str
    detail: str


@dataclass(frozen=True)
class GptpAuditConfig:
    iface: str                       # the port under audit
    known_sources: tuple[str, ...] = ()  # source port identities allowed to send Pdelay responses
    max_rate_ppm: float = DEFAULT_MAX_RATE_PPM
    dry_run: bool = False

    def __post_init__(self) -> None:
        for source in self.known_sources:
            normalize_source(source)
        if self.max_rate_ppm <= 0:
            raise ValueError("The maximum rate offset must be greater than zero.")


@dataclass
class GptpAuditStats:
    sensor_mac: str = ""
    frames_seen: int = 0
    findings: list[GptpFinding] = field(default_factory=list)
    status: str = ""


def normalize_source(value: str) -> str:
    """A 10-octet source port identity as 20 lowercase hex digits. Accepts colons."""
    digits = value.replace(":", "").strip().lower()
    if len(digits) != SOURCE_LENGTH * 2 or any(c not in "0123456789abcdef" for c in digits):
        raise ValueError("A source port identity is 10 octets, written as 20 hex digits, with or without colons.")
    return digits


def parse_gptp(data: bytes) -> GptpMessage | None:
    """A GptpMessage for a gPTP frame, or None for any other frame or a truncated one."""
    if len(data) < ETHERNET_HEADER_LENGTH + PTP_HEADER_LENGTH:
        return None
    if int.from_bytes(data[12:14], "big") != ETHERTYPE_PTP:
        return None
    header = data[ETHERNET_HEADER_LENGTH:ETHERNET_HEADER_LENGTH + PTP_HEADER_LENGTH]
    msg_type = header[0] & 0x0F
    rate = None
    if msg_type == MSG_FOLLOW_UP:
        rate = _rate_ppm(data)
    return GptpMessage(
        source_mac=":".join(f"{b:02x}" for b in data[6:12]),
        msg_type=msg_type,
        domain=header[4],
        source=header[20:20 + SOURCE_LENGTH].hex(),
        sequence=int.from_bytes(header[30:32], "big"),
        rate_ppm=rate,
    )


def _rate_ppm(data: bytes) -> float | None:
    """Cumulative rate offset in ppm from the Follow_Up organization TLV, or None if the TLV is absent.

    The layout (type, length, organization, subtype, then a signed 32-bit rate offset) is NOT verified.
    """
    tlv = data[TLV_OFFSET:TLV_OFFSET + 10 + 4]
    if len(tlv) < 14:
        return None
    if int.from_bytes(tlv[0:2], "big") != TLV_TYPE_ORGANIZATION:
        return None
    if tlv[4:7] != ORGANIZATION_IEEE_802_1 or tlv[7:10] != FOLLOW_UP_SUBTYPE:
        return None
    raw = int.from_bytes(tlv[10:14], "big", signed=True)
    return raw / RATE_OFFSET_SCALE * 1e6


@dataclass
class GptpAuditState:
    """Keeps what has been seen and returns each new finding once."""

    known_sources: frozenset[str] = frozenset()
    max_rate_ppm: float = DEFAULT_MAX_RATE_PPM
    sync_sources: dict[int, set[str]] = field(default_factory=lambda: defaultdict(set))
    recent_syncs: dict[str, deque] = field(default_factory=lambda: defaultdict(lambda: deque(maxlen=RECENT_SYNC_WINDOW)))
    reported: set[tuple[str, int, str]] = field(default_factory=set)

    def add(self, msg: GptpMessage) -> list[GptpFinding]:
        candidates: list[GptpFinding] = []
        if msg.msg_type == MSG_SYNC:
            self.sync_sources[msg.domain].add(msg.source)
            self.recent_syncs[msg.source].append(msg.sequence)
            count = len(self.sync_sources[msg.domain])
            if count > 1:
                candidates.append(GptpFinding(
                    "competing_sync_sources", msg.domain, msg.source,
                    f"{count} source ports send Sync in domain {msg.domain}",
                ))
        elif msg.msg_type == MSG_FOLLOW_UP:
            if msg.sequence not in self.recent_syncs[msg.source]:
                candidates.append(GptpFinding(
                    "orphan_follow_up", msg.domain, msg.source,
                    f"Follow_Up sequence {msg.sequence} has no Sync from this source in the last "
                    f"{RECENT_SYNC_WINDOW} Sync messages",
                ))
            if msg.rate_ppm is not None and abs(msg.rate_ppm) > self.max_rate_ppm:
                candidates.append(GptpFinding(
                    "rate_offset_out_of_bounds", msg.domain, msg.source,
                    f"rate offset {msg.rate_ppm:.1f} ppm is outside +/-{self.max_rate_ppm:g} ppm (NOT verified scale)",
                ))
        elif msg.msg_type in PDELAY_MESSAGES and self.known_sources and msg.source not in self.known_sources:
            candidates.append(GptpFinding(
                "unexpected_pdelay_responder", msg.domain, msg.source,
                "peer-delay response from a source port that is not in the known list",
            ))

        new = []
        for finding in candidates:
            key = (finding.kind, finding.domain, finding.source)
            if key not in self.reported:
                self.reported.add(key)
                new.append(finding)
        return new


def run_gptp_audit(
    config: GptpAuditConfig,
    stop_event: threading.Event,
    on_progress: Callable[[GptpAuditStats], None],
    run: Runner | None = None,
    sniffer_factory: Callable[..., Any] = AsyncSniffer,
) -> GptpAuditStats:
    """Capture gPTP frames on the port until `stop_event`, reporting each new finding once. Nothing is sent."""
    run = run or run_command

    if config.dry_run:
        stats = GptpAuditStats(
            status=f"Dry run: would capture gPTP frames on {config.iface} and report findings. Nothing sent.",
        )
        on_progress(replace(stats))
        return stats

    known = frozenset(normalize_source(s) for s in config.known_sources)
    state = GptpAuditState(known_sources=known, max_rate_ppm=config.max_rate_ppm)
    stats = GptpAuditStats(sensor_mac=read_interface_mac(config.iface, run))
    lock = threading.Lock()

    def on_packet(packet: Packet) -> None:
        msg = parse_gptp(bytes(packet))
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
                f"{len(stats.findings)} finding(s) across {stats.frames_seen} gPTP frame(s). Each is a lead for review, "
                "not a verdict: confirm it on the device."
            )
        elif stats.frames_seen:
            stats.status = f"{stats.frames_seen} gPTP frame(s) heard and no finding raised."
        else:
            stats.status = "No gPTP frames were heard, so nothing was checked."
    return stats
