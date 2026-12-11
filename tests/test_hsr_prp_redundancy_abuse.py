import struct
import threading

import pytest

from macabre.attacks import hsr_prp_redundancy_abuse as rp
from macabre.attacks.hsr_prp_redundancy_abuse import RedundancyConfig

SOURCE = "02:00:00:00:00:d0"


def config(**overrides):
    values = dict(iface="eth9", source_mac=SOURCE, count=3, interval=0.001)
    values.update(overrides)
    return RedundancyConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_hsr_frame_has_ethertype_892f_and_six_octet_tag():
    raw = bytes(rp.build_hsr_frame(SOURCE, "ff:ff:ff:ff:ff:ff", 3, 0x1234, 0x0800, b"\xaa\xbb"))

    assert raw[12:14] == b"\x89\x2f"
    path_and_size, seq, encap = struct.unpack(">HHH", raw[14:20])
    assert path_and_size >> 12 == 3  # path
    assert path_and_size & 0x0FFF == 2 + 2  # LSDU: encapsulated EtherType plus payload
    assert seq == 0x1234
    assert encap == 0x0800
    assert raw[20:22] == b"\xaa\xbb"


def test_prp_frame_carries_trailer_at_the_end_with_suffix():
    raw = bytes(rp.build_prp_frame(SOURCE, "ff:ff:ff:ff:ff:ff", 0xA, 0x0102, 0x0800, b"\x01\x02\x03\x04"))

    assert raw[12:14] == b"\x08\x00"  # inner EtherType on the Ethernet header
    seq, lan_size, suffix = struct.unpack(">HHH", raw[-6:])
    assert seq == 0x0102
    assert lan_size >> 12 == 0xA
    assert suffix == 0x88FB


def test_prp_frame_is_padded_to_the_ethernet_minimum_before_the_trailer():
    raw = bytes(rp.build_prp_frame(SOURCE, "ff:ff:ff:ff:ff:ff", 0xA, 1, 0x0800, b"\x01"))

    assert len(raw) == rp.MIN_FRAME_LENGTH
    _seq, lan_size, _suffix = struct.unpack(">HHH", raw[-6:])
    assert lan_size & 0x0FFF == rp.MIN_FRAME_LENGTH - 14 - 6  # LSDU counts the padded payload


def test_long_prp_payload_is_not_padded_but_keeps_the_trailer_last():
    payload = b"\x55" * 100
    raw = bytes(rp.build_prp_frame(SOURCE, "ff:ff:ff:ff:ff:ff", 0xA, 1, 0x0800, payload))

    assert len(raw) == 14 + 100 + 6
    assert raw[14:114] == payload


def test_advance_mode_rises_the_sequence_number():
    frames = rp.redundancy_frames(config(scheme="hsr", sequence_mode="advance", sequence_start=10, count=3), SOURCE)
    seqs = [struct.unpack(">H", bytes(f)[16:18])[0] for f in frames]

    assert seqs == [10, 11, 12]


def test_repeat_mode_keeps_one_sequence_number():
    frames = rp.redundancy_frames(config(scheme="hsr", sequence_mode="repeat", sequence_start=10, count=3), SOURCE)
    seqs = [struct.unpack(">H", bytes(f)[16:18])[0] for f in frames]

    assert seqs == [10, 10, 10]


def test_advance_mode_wraps_at_16_bits():
    frames = rp.redundancy_frames(config(scheme="prp", sequence_mode="advance", sequence_start=0xFFFF, count=2),
                                  SOURCE)
    seqs = [struct.unpack(">H", bytes(f)[-6:-4])[0] for f in frames]

    assert seqs == [0xFFFF, 0x0000]


def test_run_sends_each_frame_on_the_interface():
    sent = []
    stats = rp.run_redundancy_abuse(config(count=2), threading.Event(), lambda _s: None, send=capture(sent))

    assert [iface for iface, _f in sent] == ["eth9", "eth9"]
    assert stats.frames == 2


def test_stop_event_ends_the_run_early():
    stop = threading.Event()
    stop.set()
    sent = []

    stats = rp.run_redundancy_abuse(config(count=5), stop, lambda _s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0


def test_dry_run_sends_nothing():
    sent = []

    stats = rp.run_redundancy_abuse(config(dry_run=True), threading.Event(), lambda _s: None, send=capture(sent))

    assert sent == []
    assert "Dry run" in stats.status


def test_mac_is_read_from_the_interface_when_not_given():
    sent = []

    def fake_run(args):
        return "2: eth9: <BROADCAST,MULTICAST,UP> mtu 1500 link/ether 02:00:00:00:00:99 brd ff:ff:ff:ff:ff:ff"

    stats = rp.run_redundancy_abuse(config(source_mac="", count=1), threading.Event(), lambda _s: None,
                                    run=fake_run, send=capture(sent))

    assert stats.source_mac == "02:00:00:00:00:99"
    assert sent


def test_unknown_scheme_and_mode_are_rejected():
    with pytest.raises(ValueError):
        config(scheme="ring")
    with pytest.raises(ValueError):
        config(sequence_mode="random")


@pytest.mark.parametrize("ethertype", [0x892F, 0x88FB, 0x0100])
def test_inner_ethertype_limits(ethertype):
    with pytest.raises(ValueError):
        config(inner_ethertype=ethertype)


@pytest.mark.parametrize("field,value", [("path", 16), ("lan_id", 16), ("sequence_start", 0x10000)])
def test_tag_field_bounds(field, value):
    with pytest.raises(ValueError):
        config(**{field: value})


def test_payload_bounds():
    with pytest.raises(ValueError):
        config(payload=b"")
    with pytest.raises(ValueError):
        config(payload=b"\x00" * 1401)


@pytest.mark.parametrize("count", [0, 21])
def test_count_bounds(count):
    with pytest.raises(ValueError):
        config(count=count)


@pytest.mark.parametrize("interval", [0.0, 10.5])
def test_interval_bounds(interval):
    with pytest.raises(ValueError):
        config(interval=interval)


def test_destination_must_be_six_octets():
    with pytest.raises(ValueError):
        config(destination="ff:ff:ff:ff:ff")
