import struct
import threading

import pytest

from macabre.attacks import profinet_dcp_identify_flooding as flood
from macabre.attacks.profinet_dcp_identify_flooding import DcpFloodConfig

SOURCE = "02:00:00:00:00:c0"


def config(**overrides):
    values = dict(iface="eth9", source_mac=SOURCE, count=3, interval=0.001)
    values.update(overrides)
    return DcpFloodConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_payload_is_identify_request_with_all_selector_block():
    payload = flood.build_identify_request_payload(0x01020304)

    assert payload[0] == 0x05  # Identify
    assert payload[1] == 0x00  # request
    assert payload[2:6] == bytes.fromhex("01020304")  # Xid
    assert payload[6:8] == b"\x00\x80"  # response delay (not verified)
    assert struct.unpack(">H", payload[8:10])[0] == len(payload) - 10  # DCP data length
    assert payload[10:14] == bytes.fromhex("ffff0002")  # All selector, length 2
    assert payload[14:16] == b"\x00\x00"  # BlockInfo, no value


def test_frame_has_dcp_multicast_destination_ethertype_and_request_frame_id():
    frame = flood.build_dcp_request_frame(SOURCE, flood.DCP_MULTICAST, 1)
    raw = bytes(frame)

    assert raw[0:6] == bytes.fromhex("010ecf000000")
    assert raw[6:12] == bytes.fromhex("0200000000c0")
    assert raw[12:14] == b"\x88\x92"
    assert raw[14:16] == b"\xfe\xfe"  # FrameID Identify request
    assert len(raw) == 14 + 2 + 16


def test_each_request_uses_the_next_xid():
    sent = []
    stats = flood.run_profinet_dcp_flood(
        config(count=3, xid_start=0x10),
        threading.Event(),
        lambda _s: None,
        send=capture(sent),
    )

    xids = [struct.unpack(">I", bytes(frame)[16 + 2:16 + 6])[0] for _iface, frame in sent]
    assert xids == [0x10, 0x11, 0x12]
    assert stats.frames == 3
    assert all(iface == "eth9" for iface, _frame in sent)


def test_xid_wraps_at_32_bits():
    sent = []
    flood.run_profinet_dcp_flood(
        config(count=2, xid_start=0xFFFFFFFF),
        threading.Event(),
        lambda _s: None,
        send=capture(sent),
    )

    xids = [struct.unpack(">I", bytes(frame)[18:22])[0] for _iface, frame in sent]
    assert xids == [0xFFFFFFFF, 0x00000000]


def test_stop_event_ends_the_run_early():
    stop = threading.Event()
    stop.set()
    sent = []

    stats = flood.run_profinet_dcp_flood(config(count=5), stop, lambda _s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0


def test_dry_run_sends_nothing():
    sent = []

    stats = flood.run_profinet_dcp_flood(
        config(dry_run=True), threading.Event(), lambda _s: None, send=capture(sent)
    )

    assert sent == []
    assert "Dry run" in stats.status


def test_mac_is_read_from_the_interface_when_not_given():
    sent = []
    calls = []

    def fake_run(args):
        calls.append(args)
        return "2: eth9: <BROADCAST,MULTICAST,UP> mtu 1500 link/ether 02:00:00:00:00:99 brd ff:ff:ff:ff:ff:ff"

    stats = flood.run_profinet_dcp_flood(
        config(source_mac="", count=1),
        threading.Event(),
        lambda _s: None,
        run=fake_run,
        send=capture(sent),
    )

    assert stats.source_mac == "02:00:00:00:00:99"
    assert sent


@pytest.mark.parametrize("count", [0, 1001])
def test_count_bounds(count):
    with pytest.raises(ValueError):
        config(count=count)


@pytest.mark.parametrize("interval", [0.0, 10.5])
def test_interval_bounds(interval):
    with pytest.raises(ValueError):
        config(interval=interval)


def test_xid_out_of_range_is_rejected():
    with pytest.raises(ValueError):
        config(xid_start=0x1_0000_0000)


def test_destination_must_be_six_octets():
    with pytest.raises(ValueError):
        config(destination="01:0e:cf:00:00")


def test_bad_source_mac_is_rejected():
    with pytest.raises(ValueError):
        config(source_mac="not-a-mac")
