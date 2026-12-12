import struct
import threading

import pytest
from scapy.all import IP, TCP, Raw, wrpcap, Ether

from macabre.attacks import evpn_route_audit as audit
from macabre.attacks.evpn_route_audit import (
    EvpnAuditConfig,
    EvpnRoute,
    EvpnState,
    extract_streams,
    parse_update,
    read_bgp_messages,
    routes_from_packets,
    run_evpn_audit,
)

RD = "00000000000000010001"[:16].ljust(16, "0")
RD_HEX = "0001" + "0000" + "00000001"
MAC = "02:00:00:00:00:a1"
PE_1 = "10.0.0.1"
PE_2 = "10.0.0.2"


def route2(mac=MAC, rd=RD_HEX):
    route = bytes.fromhex(rd) + bytes(10) + bytes(4) + bytes([48]) + bytes.fromhex(mac.replace(":", "")) + bytes([0]) + bytes(3)
    return bytes([2, len(route)]) + route


def update_body(pe, mac=MAC, seq=None, routes=None):
    nlri = routes if routes is not None else route2(mac)
    mp = struct.pack(">HBB", 25, 70, 4) + bytes(map(int, pe.split("."))) + bytes([0]) + nlri
    attrs = bytes([0x90, 14]) + struct.pack(">H", len(mp)) + mp
    if seq is not None:
        value = bytes([6, 0, 1, 0]) + struct.pack(">I", seq)
        attrs += bytes([0xD0, 16]) + struct.pack(">H", len(value)) + value
    return struct.pack(">H", 0) + struct.pack(">H", len(attrs)) + attrs


def bgp_message(body, msg_type=2):
    return b"\xff" * 16 + struct.pack(">H", 19 + len(body)) + bytes([msg_type]) + body


def test_read_bgp_messages_splits_a_stream():
    stream = bgp_message(b"\x00\x00\x00\x00") + bgp_message(b"", msg_type=4)

    assert read_bgp_messages(stream) == [(2, b"\x00\x00\x00\x00"), (4, b"")]


def test_read_bgp_messages_stops_at_a_damaged_message():
    assert read_bgp_messages(b"\x00" * 19) == []


def test_parse_update_reads_a_route_type_2_with_its_originator_and_sequence():
    routes = parse_update(update_body(PE_1, seq=7))

    assert routes == [EvpnRoute(rd=RD_HEX, mac=MAC, originator=PE_1, sequence=7)]


def test_update_without_mobility_community_has_no_sequence():
    assert parse_update(update_body(PE_1))[0].sequence is None


def test_non_evpn_update_gives_no_routes():
    body = update_body(PE_1)
    assert parse_update(body.replace(struct.pack(">H", 25), struct.pack(">H", 1), 1)) == []


def test_extract_streams_reorders_segments_without_a_gap():
    flow = ("10.0.0.1", 179, "10.0.0.2", 40000)
    segments = [(flow, 1002, b"CD"), (flow, 1000, b"AB")]

    assert extract_streams(segments)[flow] == b"ABCD"


def test_extract_streams_stops_at_a_gap():
    flow = ("10.0.0.1", 179, "10.0.0.2", 40000)
    segments = [(flow, 1005, b"CD"), (flow, 1000, b"AB")]

    assert extract_streams(segments)[flow] == b"AB"


def test_extract_streams_keeps_an_overlap_once():
    flow = ("10.0.0.1", 179, "10.0.0.2", 40000)
    segments = [(flow, 1000, b"ABCD"), (flow, 1002, b"CDEF")]

    assert extract_streams(segments)[flow] == b"ABCDEF"


def route(pe, seq=None, mac=MAC):
    return EvpnRoute(rd=RD_HEX, mac=mac, originator=pe, sequence=seq)


def test_first_advertisement_raises_nothing():
    assert EvpnState().add(route(PE_1, seq=1)) == []


def test_legitimate_move_with_a_higher_sequence_raises_nothing():
    state = EvpnState()
    state.add(route(PE_1, seq=1))

    assert state.add(route(PE_2, seq=2)) == []


def test_second_originator_without_higher_sequence_is_a_duplicate():
    state = EvpnState()
    state.add(route(PE_1, seq=3))

    findings = state.add(route(PE_2, seq=3))

    assert [f.kind for f in findings] == ["duplicate_mac_advertisement"]


def test_second_originator_without_any_sequence_is_a_duplicate():
    state = EvpnState()
    state.add(route(PE_1))

    assert [f.kind for f in state.add(route(PE_2))] == ["duplicate_mac_advertisement"]


def test_sequence_going_down_for_one_originator_is_a_regression():
    state = EvpnState()
    state.add(route(PE_1, seq=9))

    assert [f.kind for f in state.add(route(PE_1, seq=4))] == ["mac_mobility_sequence_regression"]


def test_unexpected_originator_is_flagged_when_a_list_is_given():
    state = EvpnState(known=frozenset({PE_1}))

    assert [f.kind for f in state.add(route(PE_2, seq=1))] == ["unexpected_originator"]


def test_unexpected_originator_is_not_checked_without_a_list():
    assert EvpnState().add(route(PE_2, seq=1)) == []


def test_a_finding_is_reported_once():
    state = EvpnState()
    state.add(route(PE_1, seq=3))
    state.add(route(PE_2, seq=3))

    assert state.add(route(PE_2, seq=3)) == []


def packets_for(bodies, pe_src="10.0.0.1", pe_dst="10.0.0.2", seq=1000):
    packets = []
    offset = 0
    for body in bodies:
        message = bgp_message(body)
        packets.append(Ether() / IP(src=pe_src, dst=pe_dst) / TCP(sport=179, dport=40000, seq=seq + offset, flags="PA")
                       / Raw(load=message))
        offset += len(message)
    return packets


def test_routes_are_read_from_scapy_packets():
    packets = packets_for([update_body(PE_1, seq=5)])

    assert routes_from_packets(packets) == [EvpnRoute(rd=RD_HEX, mac=MAC, originator=PE_1, sequence=5)]


def test_non_bgp_traffic_is_ignored():
    packet = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=80, dport=40000) / Raw(load=b"hello")

    assert routes_from_packets([packet]) == []


def test_run_audit_on_a_written_capture(tmp_path):
    path = tmp_path / "bgp.pcap"
    wrpcap(str(path), packets_for([update_body(PE_1, seq=1), update_body(PE_2, seq=1)]))

    stats = run_evpn_audit(EvpnAuditConfig(pcap_path=str(path)), threading.Event(), lambda _s: None)

    assert stats.routes_seen == 2
    assert [f.kind for f in stats.findings] == ["duplicate_mac_advertisement"]
    assert "lead for review" in stats.status


def test_dry_run_reads_nothing():
    stats = run_evpn_audit(EvpnAuditConfig(pcap_path="/nope.pcap", dry_run=True), threading.Event(), lambda _s: None)

    assert "Dry run" in stats.status
    assert stats.routes_seen == 0
