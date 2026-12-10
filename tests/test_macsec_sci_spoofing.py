import struct
import threading

import pytest

from macabre.attacks import macsec_sci_spoofing as sci
from macabre.attacks.macsec_sci_spoofing import SciConfig

SOURCE = "02:00:00:00:00:c0"
SCI_MAC = "02:00:00:00:00:aa"
SCI_MAC_BYTES = bytes.fromhex("0200000000aa")


def config(**overrides):
    values = dict(iface="eth9", source_mac=SOURCE, count=2, interval=0.001)
    values.update(overrides)
    return SciConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_sectag_is_tci_sl_pn_then_sci_with_sc_bit_set():
    tag = sci.build_sectag(SCI_MAC_BYTES, 7, end_station=False, association=0, packet_number=5, encrypt=True)

    assert len(tag) == 14
    assert tag[0] & 0x20  # SC bit: SCI present
    assert tag[1] == 0  # short length 0
    assert tag[2:6] == struct.pack(">I", 5)
    assert tag[6:12] == SCI_MAC_BYTES
    assert tag[12:14] == b"\x00\x07"


def test_tci_bits_for_end_station_and_encryption():
    tag = sci.build_sectag(SCI_MAC_BYTES, 1, end_station=True, association=2, packet_number=1, encrypt=True)

    assert tag[0] == 0x20 | 0x40 | 0x08 | 0x04 | 0x02  # SC, ES, E, C, AN 2
    assert tag[0] & 0x80 == 0  # version bit clear


def test_encrypt_off_clears_e_and_c_bits():
    tag = sci.build_sectag(SCI_MAC_BYTES, 1, end_station=False, association=0, packet_number=1, encrypt=False)

    assert tag[0] == 0x20


def test_association_is_limited_to_two_bits():
    with pytest.raises(ValueError, match="association"):
        config(association=4)


def test_packet_number_zero_is_rejected():
    with pytest.raises(ValueError, match="packet number"):
        config(packet_number=0)


def test_packet_numbers_may_not_pass_the_32_bit_limit():
    with pytest.raises(ValueError, match="4294967295"):
        config(packet_number=0xFFFFFFFF, count=2)


def test_sci_port_outside_16_bits_is_rejected():
    with pytest.raises(ValueError, match="port"):
        config(sci_port=0x10000)


def test_frame_has_macsec_ethertype_sectag_payload_and_icv_placeholder():
    frame = sci.build_sci_frame(SOURCE, "ff:ff:ff:ff:ff:ff", SCI_MAC, 1, False, 0, 9, True)
    raw = bytes(frame.payload.load)

    assert frame.type == 0x88E5
    assert raw[0:14] == sci.build_sectag(SCI_MAC_BYTES, 1, False, 0, 9, True)
    assert raw[14:-16] == sci.PAYLOAD
    assert raw[-16:] == bytes(16)


def test_dry_run_builds_but_does_not_send():
    sent = []
    stats = sci.run_macsec_sci(
        config(dry_run=True, sci_mac=SCI_MAC), threading.Event(), lambda _s: None,
        run=lambda *a, **k: None, send=capture(sent),
    )

    assert sent == []
    assert "Dry run" in stats.status
    assert stats.sci == f"{SCI_MAC}/1"


def test_run_sends_count_frames_with_increasing_packet_numbers():
    sent = []
    stats = sci.run_macsec_sci(
        config(count=3, packet_number=10, sci_mac=SCI_MAC), threading.Event(), lambda _s: None,
        run=lambda *a, **k: None, send=capture(sent),
    )

    assert stats.frames == 3
    pns = [struct.unpack(">I", bytes(frame.payload.load)[2:6])[0] for _, frame in sent]
    assert pns == [10, 11, 12]
    assert all(iface == "eth9" for iface, _ in sent)


def test_stop_event_prevents_sending():
    sent = []
    stop = threading.Event()
    stop.set()
    stats = sci.run_macsec_sci(
        config(count=3), stop, lambda _s: None, run=lambda *a, **k: None, send=capture(sent),
    )

    assert stats.frames == 0
    assert sent == []
