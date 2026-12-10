import threading

import pytest

from macabre.attacks import g8032_erps_control_spoofing as g8032
from macabre.attacks.g8032_erps_control_spoofing import RapsConfig

SOURCE = "02:00:00:00:00:c0"
NODE = "02:00:00:00:00:aa"
NODE_BYTES = bytes.fromhex("0200000000aa")


def config(**overrides):
    values = dict(iface="eth9", ring_id=1, request="SF", source_mac=SOURCE, count=2, interval=0.001)
    values.update(overrides)
    return RapsConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_pdu_is_37_octets_with_oam_header_fields():
    pdu = g8032.build_raps_pdu(7, "SF", False, NODE_BYTES)

    assert len(pdu) == 37
    assert pdu[0] == (7 << 5) | 0  # MEL in the top 3 bits, version 0
    assert pdu[1] == 40  # OpCode: R-APS
    assert pdu[2] == 0  # flags clear
    assert pdu[3] == 32  # first TLV offset
    assert pdu[-1] == 0  # end TLV


def test_sf_request_is_1011_in_the_high_nibble_of_octet_1():
    info = g8032.build_raps_info("SF", False, NODE_BYTES)

    assert info[0] == 0xB0


def test_nr_request_is_0000_and_rb_sets_the_flag_bit():
    assert g8032.build_raps_info("NR", False, NODE_BYTES)[0] == 0x00
    assert g8032.build_raps_info("NR", True, NODE_BYTES)[0] == 0x08


def test_node_id_sits_at_octets_2_to_7_of_the_information_field():
    info = g8032.build_raps_info("SF", False, NODE_BYTES)

    assert info[1:7] == NODE_BYTES
    assert info[7:] == bytes(25)


def test_ring_destination_uses_the_ring_id_in_the_last_octet():
    assert g8032.ring_destination(1) == "01:19:a7:00:00:01"
    assert g8032.ring_destination(239) == "01:19:a7:00:00:ef"


def test_ring_id_outside_1_to_239_is_rejected():
    with pytest.raises(ValueError, match="ring ID"):
        config(ring_id=0)
    with pytest.raises(ValueError, match="ring ID"):
        config(ring_id=240)


def test_request_must_be_sf_or_nr():
    with pytest.raises(ValueError, match="SF or NR"):
        config(request="MS")


def test_rb_flag_is_only_allowed_with_nr():
    with pytest.raises(ValueError, match="RB"):
        config(request="SF", rb=True)


def test_mel_out_of_range_is_rejected():
    with pytest.raises(ValueError, match="MEL"):
        config(md_level=8)


def test_invalid_node_id_is_rejected():
    with pytest.raises(ValueError):
        config(node_id="ff:ff:ff:ff:ff:ff")


def test_frame_has_ring_destination_oam_ethertype_and_source():
    frame = g8032.build_raps_frame(SOURCE, 1, 7, "SF", False, NODE)

    assert frame.dst == "01:19:a7:00:00:01"
    assert frame.src == SOURCE
    assert frame.type == 0x8902


def test_dry_run_builds_but_does_not_send():
    sent = []
    stats = g8032.run_g8032_raps(
        config(dry_run=True), threading.Event(), lambda _s: None,
        run=lambda *a, **k: None, send=capture(sent),
    )

    assert sent == []
    assert "Dry run" in stats.status
    assert "R-APS (SF)" in stats.status


def test_run_sends_the_requested_count():
    sent = []
    stats = g8032.run_g8032_raps(
        config(count=3), threading.Event(), lambda _s: None,
        run=lambda *a, **k: None, send=capture(sent),
    )

    assert stats.frames == 3
    assert len(sent) == 3
    assert all(iface == "eth9" for iface, _ in sent)


def test_stop_event_prevents_sending():
    sent = []
    stop = threading.Event()
    stop.set()
    stats = g8032.run_g8032_raps(
        config(count=3), stop, lambda _s: None,
        run=lambda *a, **k: None, send=capture(sent),
    )

    assert stats.frames == 0
    assert sent == []
