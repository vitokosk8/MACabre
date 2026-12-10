import struct
import threading

import pytest

from macabre.attacks import udld_spoofing as udld
from macabre.attacks.udld_spoofing import UdldFlushConfig

SOURCE = "02:00:00:00:00:a0"
SOURCE_BYTES = bytes.fromhex("0200000000a0")
DEVICE = "switch-neighbour"
PORT = "Gi1/0/24"


def config(**overrides):
    values = dict(iface="eth9", device_id=DEVICE, port_id=PORT, source_mac=SOURCE, count=2, interval=0.001)
    values.update(overrides)
    return UdldFlushConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def parse_tlvs(body: bytes) -> dict[int, bytes]:
    found = {}
    offset = 0
    while offset < len(body):
        tlv_type, length = struct.unpack_from(">HH", body, offset)
        found[tlv_type] = body[offset + 4 : offset + length]
        offset += length
    return found


def test_checksum_matches_known_values_for_odd_and_even_lengths():
    assert udld.udld_checksum(b"\x01") == 0xFFFE  # odd: last byte is the low 8 bits of a word
    assert udld.udld_checksum(b"\x01\x02") == 0xFEFD


def test_checksum_of_a_built_pdu_is_zero_when_the_checksum_is_in_place():
    pdu = udld.build_flush_pdu(DEVICE, PORT, 15)

    assert udld.udld_checksum(pdu) == 0


def test_flush_header_has_version_1_opcode_3_and_zero_flags():
    pdu = udld.build_flush_pdu(DEVICE, PORT, 15)

    assert pdu[0] == 0x23  # version 1 in the top 3 bits, opcode 3 (flush) in the low 5
    assert pdu[1] == 0x00


def test_flush_carries_device_id_port_id_and_message_interval_as_tlvs():
    pdu = udld.build_flush_pdu(DEVICE, PORT, 15)
    tlvs = parse_tlvs(pdu[4:])

    assert tlvs[udld.TLV_DEVICE_ID] == DEVICE.encode()
    assert tlvs[udld.TLV_PORT_ID] == PORT.encode()
    assert tlvs[udld.TLV_MESSAGE_INTERVAL] == bytes([15])


def test_tlv_length_counts_type_and_length_fields():
    encoded = udld.tlv(0x0002, b"abc")

    assert encoded == struct.pack(">HH", 0x0002, 7) + b"abc"


def test_frame_is_802_3_with_udld_destination_llc_and_snap():
    frame = udld.build_flush_frame(SOURCE, DEVICE, PORT, 15)
    raw = bytes(frame)

    assert raw[0:6] == bytes.fromhex("01000ccccccc")
    assert raw[6:12] == SOURCE_BYTES
    assert raw[14:17] == b"\xaa\xaa\x03"  # LLC: DSAP, SSAP, control
    assert raw[17:20] == b"\x00\x00\x0c"  # SNAP OUI
    assert raw[20:22] == b"\x01\x11"  # SNAP protocol 0x0111
    assert raw[22:] == udld.build_flush_pdu(DEVICE, PORT, 15)


@pytest.mark.parametrize(
    "overrides",
    [
        {"device_id": ""},
        {"device_id": "x" * 65},
        {"device_id": "tab\there"},
        {"port_id": ""},
        {"port_id": "é"},
        {"message_interval": 0},
        {"message_interval": 256},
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


def test_run_sends_count_flush_messages_from_the_source_mac():
    sent = []
    stats = udld.run_udld_flush(config(count=3), threading.Event(), lambda s: None, send=capture(sent))

    assert stats.frames == 3
    assert len(sent) == 3
    assert all(iface == "eth9" for iface, _ in sent)
    assert all(bytes(frame)[6:12] == SOURCE_BYTES for _, frame in sent)
    assert "Check the UDLD state" in stats.status


def test_stop_event_set_before_the_run_sends_nothing():
    sent = []
    stop = threading.Event()
    stop.set()

    stats = udld.run_udld_flush(config(), stop, lambda s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0


def test_dry_run_sends_nothing_and_says_so():
    sent = []
    stats = udld.run_udld_flush(config(dry_run=True), threading.Event(), lambda s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0
    assert "Nothing sent" in stats.status
