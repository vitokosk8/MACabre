import threading

import pytest

from macabre.attacks import ethernet_oam_spoofing as oam
from macabre.attacks.ethernet_oam_spoofing import OamLoopbackConfig

SOURCE = "02:00:00:00:00:b0"
SOURCE_BYTES = bytes.fromhex("0200000000b0")


def config(**overrides):
    values = dict(iface="eth9", command="enable", source_mac=SOURCE, count=2, interval=0.001)
    values.update(overrides)
    return OamLoopbackConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_frame_has_slow_protocols_destination_ethertype_and_oam_subtype():
    raw = bytes(oam.build_loopback_frame(SOURCE, 0x0010, "enable"))

    assert raw[0:6] == bytes.fromhex("0180c2000002")
    assert raw[6:12] == SOURCE_BYTES
    assert raw[12:14] == b"\x88\x09"
    assert raw[14] == 0x03  # subtype: OAM


def test_flags_and_code_and_command_are_where_the_spec_puts_them():
    raw = bytes(oam.build_loopback_frame(SOURCE, 0x0010, "enable"))

    assert raw[15:17] == b"\x00\x10"  # flags, 2 octets
    assert raw[17] == 0x04  # code: loopback control
    assert raw[18] == 0x01  # command: enable remote loopback


def test_disable_command_is_0x02():
    raw = bytes(oam.build_loopback_frame(SOURCE, 0x0000, "disable"))

    assert raw[18] == 0x02


def test_payload_is_padded_to_the_minimum_ethernet_payload_so_the_frame_is_60_octets_without_fcs():
    raw = bytes(oam.build_loopback_frame(SOURCE, 0x0010, "enable"))

    assert len(raw) == 60  # 14-octet Ethernet header + 46-octet payload
    assert raw[19:] == bytes(41)


@pytest.mark.parametrize(
    "overrides",
    [
        {"command": "toggle"},
        {"flags": -1},
        {"flags": 0x10000},
        {"source_mac": "not-a-mac"},
        {"count": 0},
        {"count": 21},
        {"interval": 0},
        {"interval": 11},
    ],
)
def test_config_rejects_invalid_values(overrides):
    with pytest.raises(ValueError):
        config(**overrides)


def test_config_defaults_to_enable_with_local_stable_flags():
    cfg = OamLoopbackConfig(iface="eth9")

    assert cfg.command == "enable"
    assert cfg.flags == 0x0010


def test_run_sends_count_oampdus_from_the_source_mac():
    sent = []
    stats = oam.run_ethernet_oam_loopback(config(count=3), threading.Event(), lambda s: None, send=capture(sent))

    assert stats.frames == 3
    assert len(sent) == 3
    assert all(iface == "eth9" for iface, _ in sent)
    assert all(bytes(frame)[6:12] == SOURCE_BYTES for _, frame in sent)
    assert "remote loopback" in stats.status


def test_stop_event_set_before_the_run_sends_nothing():
    sent = []
    stop = threading.Event()
    stop.set()

    stats = oam.run_ethernet_oam_loopback(config(), stop, lambda s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0


def test_dry_run_sends_nothing_and_says_so():
    sent = []
    stats = oam.run_ethernet_oam_loopback(config(dry_run=True), threading.Event(), lambda s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0
    assert "Nothing sent" in stats.status
