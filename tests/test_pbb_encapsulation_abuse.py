import threading

import pytest

from macabre.attacks import pbb_encapsulation_abuse as pbb
from macabre.attacks.pbb_encapsulation_abuse import PbbConfig

SOURCE = "02:00:00:00:00:c0"


def config(**overrides):
    values = dict(iface="eth9", source_mac=SOURCE, count=2, interval=0.001)
    values.update(overrides)
    return PbbConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def build(**overrides):
    values = dict(
        b_source=SOURCE, b_destination="ff:ff:ff:ff:ff:ff", b_vid=100, i_sid=1000, i_pcp=0,
        i_dei=False, uca=False, c_source=SOURCE, c_destination="ff:ff:ff:ff:ff:ff", payload=b"probe",
    )
    values.update(overrides)
    return bytes(pbb.build_pbb_frame(**values))


def test_b_tag_is_0x88a8_at_octet_12_with_vid_at_14():
    raw = build(b_vid=0x123)

    assert raw[12:14] == b"\x88\xa8"
    assert raw[14:16] == b"\x01\x23"  # PCP 0, DEI 0, VID 0x123


def test_i_tag_is_0x88e7_at_octet_16_and_carries_the_24_bit_i_sid():
    raw = build(i_sid=0x0ABCDE)

    assert raw[16:18] == b"\x88\xe7"
    assert raw[19:22] == b"\x0a\xbc\xde"


def test_i_tag_flags_put_pcp_top_then_dei_then_uca():
    assert pbb.build_i_tag_flags(7, True, True) == 0b11111000
    assert pbb.build_i_tag_flags(0, False, False) == 0


def test_customer_addresses_and_payload_follow_the_i_tag():
    raw = build(c_destination="02:00:00:00:00:aa", c_source="02:00:00:00:00:bb", payload=b"xyz")

    assert raw[22:28] == bytes.fromhex("0200000000aa")
    assert raw[28:34] == bytes.fromhex("0200000000bb")
    assert raw[34:] == b"xyz"


def test_frame_length_is_34_octets_before_the_payload():
    assert len(build(payload=b"abcdefghijklmnopq")) == 34 + 17


def test_b_vid_out_of_range_is_rejected():
    with pytest.raises(ValueError, match="VLAN"):
        config(b_vid=4096)


def test_i_sid_out_of_range_is_rejected():
    with pytest.raises(ValueError, match="I-SID"):
        config(i_sid=0x1000000)


def test_i_pcp_out_of_range_is_rejected():
    with pytest.raises(ValueError, match="priority"):
        config(i_pcp=8)


def test_empty_payload_is_rejected():
    with pytest.raises(ValueError, match="payload"):
        config(payload=b"")


def test_dry_run_builds_but_does_not_send():
    sent = []
    stats = pbb.run_pbb_encapsulation(
        config(dry_run=True, i_sid=4242), threading.Event(), lambda _s: None,
        run=lambda *a, **k: None, send=capture(sent),
    )

    assert sent == []
    assert "I-SID 4242" in stats.status


def test_run_sends_count_frames_with_the_configured_i_sid():
    sent = []
    stats = pbb.run_pbb_encapsulation(
        config(count=3, i_sid=777), threading.Event(), lambda _s: None,
        run=lambda *a, **k: None, send=capture(sent),
    )

    assert stats.frames == 3
    assert len(sent) == 3
    assert all(bytes(frame)[19:22] == (777).to_bytes(3, "big") for _, frame in sent)


def test_stop_event_prevents_sending():
    sent = []
    stop = threading.Event()
    stop.set()
    stats = pbb.run_pbb_encapsulation(
        config(count=3), stop, lambda _s: None, run=lambda *a, **k: None, send=capture(sent),
    )

    assert stats.frames == 0
    assert sent == []
