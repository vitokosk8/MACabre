import struct
import threading

import pytest

from macabre.attacks import ptp_ieee1588_spoofing as ptp
from macabre.attacks.ptp_ieee1588_spoofing import PtpConfig

SOURCE = "02:00:00:00:00:e0"
BASE = 1_700_000_000_000_000_000


def config(**overrides):
    values = dict(iface="eth9", source_mac=SOURCE, count=2, interval=0.001, base_time_ns=BASE)
    values.update(overrides)
    return PtpConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def decode_timestamp(data):
    return int.from_bytes(data[:6], "big") * 1_000_000_000 + struct.unpack(">I", data[6:10])[0]


def test_frame_uses_ethertype_0x88f7_and_ptp_multicast():
    raw = bytes(ptp.build_ptp_frame(config(), SOURCE, b"\x00" * 34))

    assert raw[0:6] == bytes.fromhex("011b19000000")
    assert raw[12:14] == b"\x88\xf7"


def test_header_is_34_octets_with_version_2_and_message_length():
    message = ptp.build_ptp_message(config(), ptp.MSG_SYNC, 7, 0x02, 0, b"\x00" * 10)

    assert message[0] & 0x0F == ptp.MSG_SYNC
    assert message[1] == 2  # versionPTP
    assert struct.unpack(">H", message[2:4])[0] == 44  # 34-octet header plus 10-octet body
    assert len(message) == 44
    assert message[4] == 0  # domain


def test_domain_and_port_identity_are_written():
    message = ptp.build_ptp_message(config(domain=24, port_number=3), ptp.MSG_SYNC, 1, 0, 0, b"\x00" * 10)

    assert message[4] == 24
    assert message[20:28] == bytes.fromhex("001122fffe334455")  # clock identity
    assert message[28:30] == b"\x00\x03"  # port number


def test_two_step_sync_has_flag_and_zero_origin_timestamp():
    sync, _follow_up = ptp.ptp_messages(config(), 5, BASE)

    assert sync[0] & 0x0F == ptp.MSG_SYNC
    assert sync[6] & 0x02 == 0x02  # TWO_STEP bit in the first flagField octet
    assert sync[34:44] == b"\x00" * 10  # originTimestamp zero in two-step mode


def test_follow_up_carries_the_claimed_time_with_the_offset():
    cfg = config(offset_ns=5_000_000_000)
    _sync, follow_up = ptp.ptp_messages(cfg, 5, ptp.claimed_time_ns(cfg))

    assert follow_up[0] & 0x0F == ptp.MSG_FOLLOW_UP
    assert follow_up[6] & 0x02 == 0  # no TWO_STEP on Follow_Up
    assert decode_timestamp(follow_up[34:44]) == BASE + 5_000_000_000


def test_sync_and_follow_up_share_the_sequence_number():
    sync, follow_up = ptp.ptp_messages(config(), 9, BASE)

    assert struct.unpack(">H", sync[30:32])[0] == 9
    assert struct.unpack(">H", follow_up[30:32])[0] == 9


def test_one_step_sends_a_single_sync_with_the_claimed_time():
    cfg = config(one_step=True, offset_ns=-1_000_000_000)
    messages = ptp.ptp_messages(cfg, 3, ptp.claimed_time_ns(cfg))

    assert len(messages) == 1
    assert messages[0][0] & 0x0F == ptp.MSG_SYNC
    assert messages[0][6] & 0x02 == 0  # no TWO_STEP
    assert decode_timestamp(messages[0][34:44]) == BASE - 1_000_000_000


def test_run_sends_a_pair_per_exchange_and_increments_the_sequence():
    sent = []
    stats = ptp.run_ptp_spoofing(config(count=2), threading.Event(), lambda _s: None, send=capture(sent))

    seqs = [struct.unpack(">H", bytes(frame)[14 + 30:14 + 32])[0] for _iface, frame in sent]
    assert seqs == [0, 0, 1, 1]
    assert stats.frames == 4


def test_stop_event_ends_the_run_early():
    stop = threading.Event()
    stop.set()
    sent = []

    stats = ptp.run_ptp_spoofing(config(count=5), stop, lambda _s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0


def test_dry_run_sends_nothing():
    sent = []

    stats = ptp.run_ptp_spoofing(config(dry_run=True), threading.Event(), lambda _s: None, send=capture(sent))

    assert sent == []
    assert "Dry run" in stats.status


def test_mac_is_read_from_the_interface_when_not_given():
    sent = []

    def fake_run(args):
        return "2: eth9: <BROADCAST,MULTICAST,UP> mtu 1500 link/ether 02:00:00:00:00:99 brd ff:ff:ff:ff:ff:ff"

    stats = ptp.run_ptp_spoofing(config(source_mac="", count=1), threading.Event(), lambda _s: None,
                                 run=fake_run, send=capture(sent))

    assert stats.source_mac == "02:00:00:00:00:99"
    assert sent


@pytest.mark.parametrize("offset", [10**12 + 1, -(10**12) - 1])
def test_offset_bounds(offset):
    with pytest.raises(ValueError):
        config(offset_ns=offset)


def test_negative_base_time_is_rejected():
    with pytest.raises(ValueError):
        config(base_time_ns=-1)


def test_clock_identity_must_be_eight_octets():
    with pytest.raises(ValueError):
        config(clock_identity=b"\x00" * 7)


@pytest.mark.parametrize("field,value", [("domain", 256), ("port_number", 0x10000), ("sequence_start", 0x10000),
                                         ("transport_specific", 16)])
def test_header_field_bounds(field, value):
    with pytest.raises(ValueError):
        config(**{field: value})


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
        config(destination="01:1b:19:00:00")
