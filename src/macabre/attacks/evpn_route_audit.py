"""EVPN MAC/IP advertisement audit: read BGP capture files and report signs of MAC advertisement poisoning or mobility abuse.

BGP EVPN (RFC 7432) carries MAC/IP Advertisement routes (route type 2) in BGP UPDATE messages. A route tells the other
PEs which PE a MAC address is behind, and the MAC Mobility extended community carries a sequence number that increases
when a MAC moves. This module is an audit only, and it works offline: it reads a capture file (pcap) of BGP sessions
that you already have, and it reports findings from the route type 2 advertisements it finds. It never builds,
injects or sends a BGP message or a route.

The audit reports three findings:

  1. duplicate_mac_advertisement: the same MAC (within the same route distinguisher) is advertised by two originators
     without a higher MAC Mobility sequence number on the second one. A legitimate move raises the sequence number.
  2. mac_mobility_sequence_regression: the sequence number of one originator's advertisement for a MAC goes down.
  3. unexpected_originator: an originator that is not in the operator's list of PEs. Checked only when a list is given.

Verified from the sources used: the BGP header marker of 16 octets and the UPDATE message type 2; the UPDATE layout
(withdrawn routes length, total path attribute length); the MP_REACH_NLRI fields (AFI, SAFI, next hop length, next hop,
reserved octet, NLRI); the EVPN route type 2 field order (route distinguisher 8, Ethernet segment identifier 10,
Ethernet tag 4, MAC length 1, MAC 6, IP length 1, IP 0, 4 or 16, MPLS label 3 or 6); the MAC Mobility extended
community type 0x06 and subtype 0x00; the sequence number as 4 octets.

NOT verified against the sources used, and marked here: the path attribute type codes (14 for MP_REACH_NLRI, 16 for
extended communities), the EVPN AFI 25 and SAFI 70, the position of the sequence number inside the MAC Mobility
community (this module reads four octets starting at offset 4 of the 8-octet community), and the sticky bit. The
originator is taken as the next hop of the MP_REACH_NLRI, which is an assumption about the deployment. TCP reassembly
is simplified: it follows one direction of a flow in sequence order and stops at the first gap.

A finding is a lead for review, not a verdict. Intended only for networks you own or are explicitly authorized to audit.
"""

from __future__ import annotations

import ipaddress
import threading
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

from macabre.attacks.common import Runner

BGP_PORT = 179
BGP_MARKER = b"\xff" * 16
BGP_HEADER_LENGTH = 19
MSG_UPDATE = 2                       # verified (UPDATE message type)
ATTR_MP_REACH_NLRI = 14              # NOT verified here
ATTR_EXTENDED_COMMUNITIES = 16       # NOT verified here
AFI_L2VPN = 25                       # NOT verified here
SAFI_EVPN = 70                       # NOT verified here
ROUTE_TYPE_MAC_IP = 2                # verified (route type 2)
MAC_MOBILITY_TYPE = 0x06             # verified (EVPN extended community type)
MAC_MOBILITY_SUBTYPE = 0x00          # verified (MAC Mobility sub-type)
MAC_MOBILITY_SEQUENCE_OFFSET = 4     # NOT verified: four octets at offset 4 of the 8-octet community
MAC_LENGTH_BITS = 48
EXTENDED_LENGTH_FLAG = 0x10          # verified (path attribute flags: extended length)


@dataclass(frozen=True)
class EvpnRoute:
    rd: str
    mac: str
    originator: str
    sequence: int | None


@dataclass(frozen=True)
class EvpnFinding:
    kind: str
    rd: str
    mac: str
    subject: str
    detail: str


@dataclass(frozen=True)
class EvpnAuditConfig:
    pcap_path: str
    known_originators: tuple[str, ...] = ()
    dry_run: bool = False


@dataclass
class EvpnAuditStats:
    routes_seen: int = 0
    findings: list[EvpnFinding] = field(default_factory=list)
    status: str = ""


def _be16(data: bytes, pos: int) -> int:
    return int.from_bytes(data[pos:pos + 2], "big")


def read_bgp_messages(stream: bytes) -> list[tuple[int, bytes]]:
    """(type, body) for each complete BGP message in a reassembled stream, stopping at the first damaged one."""
    messages: list[tuple[int, bytes]] = []
    pos = 0
    while pos + BGP_HEADER_LENGTH <= len(stream):
        if stream[pos:pos + 16] != BGP_MARKER:
            break
        length = _be16(stream, pos + 16)
        if length < BGP_HEADER_LENGTH or pos + length > len(stream):
            break
        messages.append((stream[pos + 18], stream[pos + BGP_HEADER_LENGTH:pos + length]))
        pos += length
    return messages


def _attributes(body: bytes) -> list[tuple[int, bytes]]:
    """Path attributes of an UPDATE body as (type code, value)."""
    if len(body) < 4:
        return []
    withdrawn = _be16(body, 0)
    total_pos = 2 + withdrawn
    if total_pos + 2 > len(body):
        return []
    total = _be16(body, total_pos)
    data = body[total_pos + 2:total_pos + 2 + total]
    attrs: list[tuple[int, bytes]] = []
    pos = 0
    while pos + 3 <= len(data):
        flags, code = data[pos], data[pos + 1]
        if flags & EXTENDED_LENGTH_FLAG:
            if pos + 4 > len(data):
                break
            length = _be16(data, pos + 2)
            start = pos + 4
        else:
            length = data[pos + 2]
            start = pos + 3
        if start + length > len(data):
            break
        attrs.append((code, data[start:start + length]))
        pos = start + length
    return attrs


def _mac_mobility_sequence(value: bytes) -> int | None:
    for pos in range(0, len(value) - 7, 8):
        community = value[pos:pos + 8]
        if community[0] == MAC_MOBILITY_TYPE and community[1] == MAC_MOBILITY_SUBTYPE:
            return int.from_bytes(community[MAC_MOBILITY_SEQUENCE_OFFSET:MAC_MOBILITY_SEQUENCE_OFFSET + 4], "big")
    return None


def _route_type_2(route: bytes, originator: str, sequence: int | None) -> EvpnRoute | None:
    if len(route) < 30:
        return None
    rd = route[0:8].hex()
    mac_bits = route[22]
    if mac_bits != MAC_LENGTH_BITS:
        return None
    mac = route[23:29].hex(":")
    ip_bytes = route[29] // 8
    if len(route) < 30 + ip_bytes:
        return None
    return EvpnRoute(rd=rd, mac=mac, originator=originator, sequence=sequence)


def parse_update(body: bytes) -> list[EvpnRoute]:
    """EVPN route type 2 advertisements carried in one UPDATE body (empty for other updates)."""
    attrs = _attributes(body)
    sequence = None
    mp_value = None
    for code, value in attrs:
        if code == ATTR_EXTENDED_COMMUNITIES:
            sequence = _mac_mobility_sequence(value)
        elif code == ATTR_MP_REACH_NLRI:
            mp_value = value
    if mp_value is None or len(mp_value) < 5:
        return []
    afi = _be16(mp_value, 0)
    safi = mp_value[2]
    nh_length = mp_value[3]
    nh = mp_value[4:4 + nh_length]
    nlri = mp_value[5 + nh_length:]
    if afi != AFI_L2VPN or safi != SAFI_EVPN:
        return []
    try:
        originator = str(ipaddress.ip_address(nh)) if len(nh) in (4, 16) else nh.hex()
    except ValueError:
        originator = nh.hex()
    routes: list[EvpnRoute] = []
    pos = 0
    while pos + 2 <= len(nlri):
        route_type, route_length = nlri[pos], nlri[pos + 1]
        route = nlri[pos + 2:pos + 2 + route_length]
        if route_type == ROUTE_TYPE_MAC_IP:
            parsed = _route_type_2(route, originator, sequence)
            if parsed is not None:
                routes.append(parsed)
        pos += 2 + route_length
    return routes


def extract_streams(segments: list[tuple[tuple[str, int, str, int], int, bytes]]) -> dict[tuple[str, int, str, int], bytes]:
    """Reassemble one direction per flow from (flow, TCP sequence, payload) segments, stopping at the first gap."""
    per_flow: dict[tuple[str, int, str, int], dict[int, bytes]] = defaultdict(dict)
    for flow, seq, payload in segments:
        per_flow[flow].setdefault(seq, payload)
    streams: dict[tuple[str, int, str, int], bytes] = {}
    for flow, pieces in per_flow.items():
        expected = min(pieces)
        out = bytearray()
        for seq in sorted(pieces):
            payload = pieces[seq]
            if seq > expected:
                break
            if seq + len(payload) <= expected:
                continue
            out += payload[expected - seq:]
            expected = seq + len(payload)
        streams[flow] = bytes(out)
    return streams


def routes_from_packets(packets: Any) -> list[EvpnRoute]:
    """Routes from every BGP stream found in a sequence of scapy packets that carry IP and TCP on port 179."""
    from scapy.all import IP, TCP, Raw  # imported here so the parser above stays free of scapy

    segments = []
    for packet in packets:
        if not (packet.haslayer(IP) and packet.haslayer(TCP)):
            continue
        tcp = packet[TCP]
        if BGP_PORT not in (tcp.sport, tcp.dport):
            continue
        if not packet.haslayer(Raw):
            continue
        ip = packet[IP]
        flow = (ip.src, tcp.sport, ip.dst, tcp.dport)
        segments.append((flow, tcp.seq, bytes(packet[Raw].load)))
    routes: list[EvpnRoute] = []
    for stream in extract_streams(segments).values():
        for msg_type, body in read_bgp_messages(stream):
            if msg_type == MSG_UPDATE:
                routes.extend(parse_update(body))
    return routes


@dataclass
class EvpnState:
    known: frozenset[str] = frozenset()
    record: dict[tuple[str, str], tuple[str, int | None]] = field(default_factory=dict)
    reported: set[tuple[str, str, str, str]] = field(default_factory=set)

    def add(self, route: EvpnRoute) -> list[EvpnFinding]:
        key = (route.rd, route.mac)
        candidates: list[EvpnFinding] = []

        if self.known and route.originator not in self.known:
            candidates.append(EvpnFinding(
                "unexpected_originator", route.rd, route.mac, route.originator,
                "advertised by an originator that is not on the operator's list of PEs",
            ))

        current = self.record.get(key)
        if current is None:
            self.record[key] = (route.originator, route.sequence)
        else:
            current_origin, current_seq = current
            if current_origin == route.originator:
                if route.sequence is not None and current_seq is not None and route.sequence < current_seq:
                    candidates.append(EvpnFinding(
                        "mac_mobility_sequence_regression", route.rd, route.mac, route.originator,
                        f"sequence went from {current_seq} to {route.sequence} for one originator",
                    ))
                self.record[key] = (route.originator, route.sequence)
            elif route.sequence is not None and current_seq is not None and route.sequence > current_seq:
                self.record[key] = (route.originator, route.sequence)  # a legitimate move
            else:
                candidates.append(EvpnFinding(
                    "duplicate_mac_advertisement", route.rd, route.mac, route.originator,
                    f"the MAC is also advertised by {current_origin} without a higher mobility sequence",
                ))

        new = []
        for finding in candidates:
            k = (finding.kind, finding.rd, finding.mac, finding.subject)
            if k not in self.reported:
                self.reported.add(k)
                new.append(finding)
        return new


def run_evpn_audit(
    config: EvpnAuditConfig,
    stop_event: threading.Event,
    on_progress: Callable[[EvpnAuditStats], None],
    run: Runner | None = None,
    reader: Callable[[str], Any] | None = None,
) -> EvpnAuditStats:
    """Read the capture file, audit its route type 2 advertisements, and report each new finding once."""
    del stop_event, run  # the file is read in one pass; nothing is sent

    if config.dry_run:
        stats = EvpnAuditStats(status=f"Dry run: would read {config.pcap_path} and audit EVPN routes. Nothing read.")
        on_progress(replace(stats))
        return stats

    if reader is None:
        from scapy.all import rdpcap

        reader = rdpcap
    packets = reader(config.pcap_path)
    known = frozenset(k.lower() for k in config.known_originators)
    state = EvpnState(known=known)
    stats = EvpnAuditStats()
    for route in routes_from_packets(packets):
        stats.routes_seen += 1
        stats.findings.extend(state.add(route))
    on_progress(replace(stats, findings=list(stats.findings)))

    if stats.findings:
        stats.status = (
            f"{len(stats.findings)} finding(s) across {stats.routes_seen} route type 2 advertisement(s). Each is a lead "
            "for review, not a verdict: confirm it on the PEs."
        )
    elif stats.routes_seen:
        stats.status = f"{stats.routes_seen} route type 2 advertisement(s) read and no finding raised."
    else:
        stats.status = "No EVPN route type 2 advertisements were found in the capture."
    return stats
