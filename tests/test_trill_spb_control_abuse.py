import struct
import threading

import pytest

from macabre.attacks import trill_spb_control_abuse as trill
from macabre.attacks.trill_spb_control_abuse import TrillConfig

SOURCE = "02:00:00:00:00:c0"
NEXT_HOP = "02:00:00:00:00:c2"


def config(**overrides):
    values = dict(iface="eth9", source_mac=SOURCE, next_hop=NEXT_HOP, count=2, interval=0.001)
    values.update(overrides)
    return TrillConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_outer_frame_uses_ethertype_0x22f3_and_next_hop():
    raw = bytes(trill.build_trill_frame(config(), SOURCE))

    assert raw[0:6] == bytes.fromhex("0200000000c2")
    assert raw[6:12] == bytes.fromhex("0200000000c0")
    assert raw[12:14] == b"\x22\xf3"


def test_trill_header_packs_version_multidestination_hop_and_nicknames():
    header = trill.build_trill_header(hop_count=20, multi_destination=True, egress=0x0003, ingress=0x0002)
    word, egress, ingress = struct.unpack(">HHH", header)

    assert word >> 14 == 0  # version 0
    assert (word >> 11) & 1 == 1  # M bit
    assert (word >> 6) & 0x1F == 0  # options length 0
    assert word & 0x3F == 20  # hop count
    assert egress == 0x0003
    assert ingress == 0x0002
    assert len(header) == 6


def test_inner_frame_follows_the_trill_header_with_the_inner_source_mac():
    raw = bytes(trill.build_trill_frame(config(inner_source="02:00:00:00:00:e1"), SOURCE))
    inner = raw[14 + 6:]

    assert inner[0:6] == b"\xff" * 6  # inner destination
    assert inner[6:12] == bytes.fromhex("0200000000e1")  # the end station the receivers learn
    assert inner[12:14] == b"\x08\x00"
    assert inner[14:18] == b"\x00\x01\x02\x03"


def test_ingress_nickname_is_the_claimed_value_in_each_frame():
    sent = []
    trill.run_trill_abuse(config(count=2, ingress_nickname=0x0777), _event(), lambda _s: None, send=capture(sent))

    for _iface, frame in sent:
        ingress = struct.unpack(">H", bytes(frame)[14 + 4:14 + 6])[0]
        assert ingress == 0x0777


def test_run_sends_each_frame_on_the_interface():
    sent = []
    stats = trill.run_trill_abuse(config(count=2), _event(), lambda _s: None, send=capture(sent))

    assert [iface for iface, _f in sent] == ["eth9", "eth9"]
    assert stats.frames == 2


def test_stop_event_ends_the_run_early():
    stop = threading.Event()
    stop.set()
    sent = []

    stats = trill.run_trill_abuse(config(count=5), stop, lambda _s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0


def test_dry_run_sends_nothing():
    sent = []

    stats = trill.run_trill_abuse(config(dry_run=True), _event(), lambda _s: None, send=capture(sent))

    assert sent == []
    assert "Dry run" in stats.status


def test_mac_is_read_from_the_interface_when_not_given():
    sent = []

    def fake_run(args):
        return "2: eth9: <BROADCAST,MULTICAST,UP> mtu 1500 link/ether 02:00:00:00:00:99 brd ff:ff:ff:ff:ff:ff"

    stats = trill.run_trill_abuse(config(source_mac="", count=1), _event(), lambda _s: None,
                                  run=fake_run, send=capture(sent))

    assert stats.source_mac == "02:00:00:00:00:99"
    assert sent


@pytest.mark.parametrize("nickname", [0x0000, 0xFFC0, 0x10000])
def test_nickname_bounds(nickname):
    with pytest.raises(ValueError):
        config(ingress_nickname=nickname)
    with pytest.raises(ValueError):
        config(egress_nickname=nickname)


@pytest.mark.parametrize("hop", [-1, 64])
def test_hop_count_bounds(hop):
    with pytest.raises(ValueError):
        config(hop_count=hop)


def test_inner_source_must_be_unicast():
    with pytest.raises(ValueError):
        config(inner_source="ff:ff:ff:ff:ff:ff")


def test_inner_ethertype_bounds():
    with pytest.raises(ValueError):
        config(inner_ethertype=0x05FF)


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


def _event():
    return threading.Event()
