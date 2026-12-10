import struct
import threading

import pytest

from macabre.attacks import pagp_spoofing as pagp
from macabre.attacks.pagp_spoofing import PagpSpoofConfig

SOURCE = "02:00:00:00:00:d0"
SOURCE_BYTES = bytes.fromhex("0200000000d0")
IMPERSONATED = "02:00:00:00:00:d1"
IMPERSONATED_BYTES = bytes.fromhex("0200000000d1")


def config(**overrides):
    values = dict(
        iface="eth9",
        impersonated_mac=IMPERSONATED,
        impersonated_ifindex=10,
        group_ifindex=20,
        source_mac=SOURCE,
        count=2,
        interval=0.001,
    )
    values.update(overrides)
    return PagpSpoofConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_info_pdu_is_46_octets_with_the_wireshark_offsets():
    pdu = pagp.build_info_pdu(config())

    assert len(pdu) == 46
    assert pdu[0] == pagp.PAGP_VERSION
    assert pdu[1] == 0x06  # flags: auto mode and consistent state
    assert pdu[2:8] == IMPERSONATED_BYTES  # local device ID
    assert pdu[10:14] == struct.pack(">I", 10)  # local sent port ifindex
    assert pdu[14:18] == struct.pack(">I", 1)  # local group capability
    assert pdu[18:22] == struct.pack(">I", 20)  # local group ifindex
    assert pdu[44:46] == b"\x00\x00"  # number of TLVs: none


def test_partner_fields_carry_the_claimed_partner_and_zero_counts():
    pdu = pagp.build_info_pdu(config(partner_mac="02:00:00:00:00:99", partner_ifindex=7))

    assert pdu[22:28] == bytes.fromhex("020000000099")  # partner device ID at offset 22
    assert pdu[30:34] == struct.pack(">I", 7)  # partner sent port ifindex at offset 30
    assert pdu[42:44] == b"\x00\x01"  # partner count is 1


def test_zero_partner_mac_is_allowed_and_encodes_as_zeros():
    pdu = pagp.build_info_pdu(config())

    assert pdu[22:28] == bytes(6)


def test_frame_is_802_3_to_the_cisco_multicast_with_snap_0x0104():
    raw = bytes(pagp.build_info_frame(SOURCE, config()))

    assert raw[0:6] == bytes.fromhex("01000ccccccc")
    assert raw[6:12] == SOURCE_BYTES
    assert raw[14:17] == b"\xaa\xaa\x03"  # LLC
    assert raw[17:20] == b"\x00\x00\x0c"  # SNAP OUI
    assert raw[20:22] == b"\x01\x04"  # SNAP protocol 0x0104
    assert raw[22:] == pagp.build_info_pdu(config())


@pytest.mark.parametrize(
    "overrides",
    [
        {"impersonated_mac": "not-a-mac"},
        {"impersonated_mac": "01:00:0c:cc:cc:cc"},
        {"impersonated_ifindex": -1},
        {"impersonated_ifindex": 0x100000000},
        {"group_capability": -1},
        {"group_ifindex": 0x100000000},
        {"partner_mac": "bad"},
        {"partner_ifindex": 0x100000000},
        {"flags": 8},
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


def test_run_sends_count_pdus_from_the_source_mac():
    sent = []
    stats = pagp.run_pagp_spoofing(config(count=3), threading.Event(), lambda s: None, send=capture(sent))

    assert stats.frames == 3
    assert len(sent) == 3
    assert all(iface == "eth9" for iface, _ in sent)
    assert all(bytes(frame)[6:12] == SOURCE_BYTES for _, frame in sent)
    assert "EtherChannel" in stats.status


def test_stop_event_set_before_the_run_sends_nothing():
    sent = []
    stop = threading.Event()
    stop.set()

    stats = pagp.run_pagp_spoofing(config(), stop, lambda s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0


def test_dry_run_sends_nothing_and_says_so():
    sent = []
    stats = pagp.run_pagp_spoofing(config(dry_run=True), threading.Event(), lambda s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0
    assert "Nothing sent" in stats.status
