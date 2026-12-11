import struct
import threading

import pytest

from macabre.attacks import profinet_dcp_spoofing as dcp
from macabre.attacks.profinet_dcp_spoofing import DcpConfig

SOURCE = "02:00:00:00:00:c0"


def config(**overrides):
    values = dict(iface="eth9", source_mac=SOURCE, count=2, interval=0.001)
    values.update(overrides)
    return DcpConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_block_length_counts_blockinfo_and_value():
    block = dcp._block(2, 3, bytes.fromhex("002a0301"))

    assert block == bytes.fromhex("020300060000002a0301")


def test_odd_length_value_is_padded_after_the_block():
    block = dcp._block(2, 2, b"pn")

    assert block == bytes.fromhex("020200040000706e")
    odd = dcp._block(2, 2, b"abc")
    assert odd[2:4] == b"\x00\x05"  # length 2 + 3
    assert len(odd) == 4 + 2 + 3 + 1  # header, BlockInfo, value, padding


def test_payload_header_is_identify_response_with_delay_and_data_length():
    payload = dcp.build_identify_response_payload("pn", 0x2A, 0x301, "192.0.2.50", 0x01020304)

    assert payload[0] == 0x05  # Identify
    assert payload[1] == 0x01  # response
    assert payload[2:6] == bytes.fromhex("01020304")  # Xid
    assert payload[6:8] == b"\x00\x00"  # response delay (not verified; 0)
    assert struct.unpack(">H", payload[8:10])[0] == len(payload) - 10


def test_device_id_block_comes_first_with_option_2_suboption_3():
    payload = dcp.build_identify_response_payload("pn", 0x2A, 0x301, "192.0.2.50", 1)

    assert payload[10:12] == b"\x02\x03"
    assert payload[12:14] == b"\x00\x06"
    assert payload[14:20] == bytes.fromhex("0000002a0301")


def test_ip_block_carries_the_address_in_its_value():
    payload = dcp.build_identify_response_payload("pn", 0x2A, 0x301, "192.0.2.50", 1)

    assert bytes.fromhex("c0000232") in payload


def test_frame_has_profinet_ethertype_and_identify_response_frame_id():
    frame = dcp.build_dcp_frame(SOURCE, "ff:ff:ff:ff:ff:ff", "pn", 0x2A, 0x301, "192.0.2.50", 1)

    assert frame.type == 0x8892
    assert bytes(frame.payload.load)[0:2] == b"\xfe\xff"


def test_station_name_longer_than_the_limit_is_rejected():
    with pytest.raises(ValueError, match="station name"):
        config(station_name="x" * 241)


def test_invalid_ip_address_is_rejected():
    with pytest.raises(ValueError):
        config(ip_address="999.1.1.1")


def test_vendor_id_out_of_range_is_rejected():
    with pytest.raises(ValueError, match="vendor"):
        config(vendor_id=0x10000)


def test_dry_run_builds_but_does_not_send():
    sent = []
    stats = dcp.run_profinet_dcp(
        config(dry_run=True, station_name="plc-07"), threading.Event(), lambda _s: None,
        run=lambda *a, **k: None, send=capture(sent),
    )

    assert sent == []
    assert "plc-07" in stats.status
    assert "Nothing sent" in stats.status


def test_run_sends_count_responses_on_the_interface():
    sent = []
    stats = dcp.run_profinet_dcp(
        config(count=3), threading.Event(), lambda _s: None,
        run=lambda *a, **k: None, send=capture(sent),
    )

    assert stats.frames == 3
    assert len(sent) == 3
    assert all(iface == "eth9" and frame.type == 0x8892 for iface, frame in sent)


def test_stop_event_prevents_sending():
    sent = []
    stop = threading.Event()
    stop.set()
    stats = dcp.run_profinet_dcp(
        config(count=3), stop, lambda _s: None, run=lambda *a, **k: None, send=capture(sent),
    )

    assert stats.frames == 0
    assert sent == []
