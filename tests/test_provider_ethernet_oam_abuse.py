import struct
import threading

import pytest

from macabre.attacks import provider_ethernet_oam_abuse as oam
from macabre.attacks.provider_ethernet_oam_abuse import ProviderOamConfig

SOURCE = "02:00:00:00:00:c0"
TARGET = "02:00:00:00:00:c2"


def config(**overrides):
    values = dict(iface="eth9", source_mac=SOURCE, target_mac=TARGET, count=2, interval=0.001)
    values.update(overrides)
    return ProviderOamConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_lbm_pdu_has_opcode_3_level_and_transaction_id():
    pdu = oam.build_lbm_pdu(level=4, transaction_id=0x01020304)

    assert pdu[0] == (4 << 5) | 0  # level 4, version 0
    assert pdu[1] == 0x03  # LBM
    assert pdu[3] == 4  # first TLV offset (NOT verified)
    assert pdu[4:8] == bytes.fromhex("01020304")
    assert pdu[8] == 0x00  # end TLV


def test_ltm_pdu_has_ttl_origin_and_target_mac():
    pdu = oam.build_ltm_pdu(level=5, transaction_id=7, ttl=64, origin=SOURCE, target=TARGET)

    assert pdu[0] == (5 << 5)
    assert pdu[1] == 0x05  # LTM
    assert pdu[3] == 17
    assert struct.unpack(">I", pdu[4:8])[0] == 7
    assert pdu[8] == 64  # TTL
    assert pdu[9:15] == bytes.fromhex("0200000000c0")  # origin MAC
    assert pdu[15:21] == bytes.fromhex("0200000000c2")  # target MAC
    assert pdu[21] == 0x00


def test_loopback_frame_goes_to_the_target_with_cfm_ethertype():
    raw = bytes(oam.build_oam_frame(config(mode="loopback"), SOURCE, 1))

    assert raw[0:6] == bytes.fromhex("0200000000c2")
    assert raw[6:12] == bytes.fromhex("0200000000c0")
    assert raw[12:14] == b"\x89\x02"


def test_linktrace_frame_goes_to_the_level_multicast():
    raw = bytes(oam.build_oam_frame(config(mode="linktrace", level=4), SOURCE, 1))

    assert raw[0:6] == bytes.fromhex("0180c2000034")
    assert raw[14 + 1] == 0x05  # LTM opcode


def test_each_message_uses_the_next_transaction_identifier():
    sent = []
    oam.run_provider_oam(config(mode="loopback", count=3, transaction_id=10), threading.Event(), lambda _s: None,
                         send=capture(sent))

    ids = [struct.unpack(">I", bytes(frame)[14 + 4:14 + 8])[0] for _iface, frame in sent]
    assert ids == [10, 11, 12]


def test_transaction_identifier_wraps_at_32_bits():
    sent = []
    oam.run_provider_oam(config(mode="loopback", count=2, transaction_id=0xFFFFFFFF), threading.Event(),
                         lambda _s: None, send=capture(sent))

    ids = [struct.unpack(">I", bytes(frame)[18:22])[0] for _iface, frame in sent]
    assert ids == [0xFFFFFFFF, 0]


def test_run_sends_each_message_on_the_interface():
    sent = []
    stats = oam.run_provider_oam(config(count=2), threading.Event(), lambda _s: None, send=capture(sent))

    assert [iface for iface, _f in sent] == ["eth9", "eth9"]
    assert stats.frames == 2


def test_stop_event_ends_the_run_early():
    stop = threading.Event()
    stop.set()
    sent = []

    stats = oam.run_provider_oam(config(count=5), stop, lambda _s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0


def test_dry_run_sends_nothing():
    sent = []

    stats = oam.run_provider_oam(config(dry_run=True), threading.Event(), lambda _s: None, send=capture(sent))

    assert sent == []
    assert "Dry run" in stats.status


def test_mac_is_read_from_the_interface_when_not_given():
    sent = []

    def fake_run(args):
        return "2: eth9: <BROADCAST,MULTICAST,UP> mtu 1500 link/ether 02:00:00:00:00:99 brd ff:ff:ff:ff:ff:ff"

    stats = oam.run_provider_oam(config(source_mac="", count=1), threading.Event(), lambda _s: None,
                                 run=fake_run, send=capture(sent))

    assert stats.source_mac == "02:00:00:00:00:99"
    assert sent


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError):
        config(mode="ping")


@pytest.mark.parametrize("level", [-1, 8])
def test_level_bounds(level):
    with pytest.raises(ValueError):
        config(level=level)


@pytest.mark.parametrize("ttl", [-1, 256])
def test_ttl_bounds(ttl):
    with pytest.raises(ValueError):
        config(ttl=ttl)


def test_transaction_identifier_bounds():
    with pytest.raises(ValueError):
        config(transaction_id=0x1_0000_0000)


@pytest.mark.parametrize("count", [0, 21])
def test_count_bounds(count):
    with pytest.raises(ValueError):
        config(count=count)


@pytest.mark.parametrize("interval", [0.0, 10.5])
def test_interval_bounds(interval):
    with pytest.raises(ValueError):
        config(interval=interval)


def test_target_must_be_a_unicast_mac():
    with pytest.raises(ValueError):
        config(target_mac="ff:ff:ff:ff:ff:ff")
