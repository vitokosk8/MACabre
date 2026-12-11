import struct
import threading

import pytest

from macabre.attacks import ethercat_frame_injection as ec
from macabre.attacks.ethercat_frame_injection import EthercatConfig

SOURCE = "02:00:00:00:00:c0"


def config(**overrides):
    values = dict(iface="eth9", source_mac=SOURCE, count=3, interval=0.001)
    values.update(overrides)
    return EthercatConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_command_codes_match_the_published_table():
    assert ec.COMMANDS["APRD"] == 1
    assert ec.COMMANDS["FPWR"] == 5
    assert ec.COMMANDS["BWR"] == 8
    assert ec.COMMANDS["LWR"] == 11
    assert ec.COMMANDS["LRW"] == 12
    assert ec.COMMANDS["FRMW"] == 14
    assert "NOP" not in ec.COMMANDS


def test_frame_header_has_length_and_command_type_one():
    pdu = ec.build_ethercat_pdu(11, 1, 0x00010000, b"\x01\x02\x03\x04")
    header = struct.unpack("<H", pdu[0:2])[0]

    assert header & 0x07FF == len(pdu) - 2  # length counts the datagram, not the header
    assert (header >> 12) == 1  # type: EtherCAT command
    assert (header >> 11) & 1 == 0  # reserved bit


def test_datagram_layout_is_command_index_address_lrcm_irq_data_wkc():
    pdu = ec.build_ethercat_pdu(11, 0x39, 0x00010000, b"\xaa\xbb")
    datagram = pdu[2:]

    assert datagram[0] == 11  # command LWR
    assert datagram[1] == 0x39  # index
    assert datagram[2:6] == bytes.fromhex("00000100")  # address, little-endian (NOT verified)
    assert struct.unpack("<H", datagram[6:8])[0] == 2  # LRCM: length 2, C and M 0
    assert datagram[8:10] == b"\x00\x00"  # IRQ
    assert datagram[10:12] == b"\xaa\xbb"  # data
    assert datagram[12:14] == b"\x00\x00"  # working counter sent as 0
    assert len(datagram) == 10 + 2 + 2


def test_frame_uses_ethertype_0x88a4_and_destination():
    raw = bytes(ec.build_ethercat_frame(SOURCE, "ff:ff:ff:ff:ff:ff", "LWR", 1, 0x10000, b"\x01"))

    assert raw[0:6] == b"\xff" * 6
    assert raw[6:12] == bytes.fromhex("0200000000c0")
    assert raw[12:14] == b"\x88\xa4"


def test_each_frame_uses_the_next_index_and_wraps_at_8_bits():
    sent = []
    stats = ec.run_ethercat_injection(
        config(count=3, index=0xFE), threading.Event(), lambda _s: None, send=capture(sent)
    )

    indexes = [bytes(frame)[16 + 1] for _iface, frame in sent]  # frame: 14 Ethernet + 2 header, then command, index
    assert indexes == [0xFE, 0xFF, 0x00]
    assert stats.frames == 3


def test_stop_event_ends_the_run_early():
    stop = threading.Event()
    stop.set()
    sent = []

    stats = ec.run_ethercat_injection(config(count=5), stop, lambda _s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0


def test_dry_run_sends_nothing():
    sent = []

    stats = ec.run_ethercat_injection(config(dry_run=True), threading.Event(), lambda _s: None, send=capture(sent))

    assert sent == []
    assert "Dry run" in stats.status


def test_mac_is_read_from_the_interface_when_not_given():
    sent = []

    def fake_run(args):
        return "2: eth9: <BROADCAST,MULTICAST,UP> mtu 1500 link/ether 02:00:00:00:00:99 brd ff:ff:ff:ff:ff:ff"

    stats = ec.run_ethercat_injection(
        config(source_mac="", count=1), threading.Event(), lambda _s: None, run=fake_run, send=capture(sent)
    )

    assert stats.source_mac == "02:00:00:00:00:99"
    assert sent


def test_unknown_command_is_rejected():
    with pytest.raises(ValueError):
        config(command="NOP")


@pytest.mark.parametrize("data", [b"", b"\x00" * 1025])
def test_data_bounds(data):
    with pytest.raises(ValueError):
        config(data=data)


def test_maximum_data_is_accepted():
    assert len(config(data=b"\x00" * 1024).data) == 1024


@pytest.mark.parametrize("count", [0, 21])
def test_count_bounds(count):
    with pytest.raises(ValueError):
        config(count=count)


@pytest.mark.parametrize("interval", [0.0, 10.5])
def test_interval_bounds(interval):
    with pytest.raises(ValueError):
        config(interval=interval)


def test_address_out_of_range_is_rejected():
    with pytest.raises(ValueError):
        config(address=0x1_0000_0000)


def test_index_out_of_range_is_rejected():
    with pytest.raises(ValueError):
        config(index=256)


def test_destination_must_be_six_octets():
    with pytest.raises(ValueError):
        config(destination="ff:ff:ff:ff:ff")
