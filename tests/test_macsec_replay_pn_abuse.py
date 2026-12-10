import struct
import threading

import pytest

from macabre.attacks import macsec_replay_pn_abuse as pn
from macabre.attacks.macsec_replay_pn_abuse import PnConfig

SOURCE = "02:00:00:00:00:c0"


def config(**overrides):
    values = dict(iface="eth9", source_mac=SOURCE, count=3, start_pn=10, interval=0.001)
    values.update(overrides)
    return PnConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def pn_of(frame):
    return struct.unpack(">I", bytes(frame.payload.load)[2:6])[0]


def test_repeat_sends_the_same_pn_every_time():
    assert pn.pn_sequence("repeat", 7, 3) == [7, 7, 7]


def test_rewind_goes_backwards_from_the_start():
    assert pn.pn_sequence("rewind", 10, 3) == [10, 9, 8]


def test_jump_moves_forward_by_the_module_step():
    assert pn.pn_sequence("jump", 1, 3) == [1, 1 + pn.JUMP_STEP, 1 + 2 * pn.JUMP_STEP]


def test_rewind_below_one_is_rejected_at_configuration_time():
    with pytest.raises(ValueError, match="range"):
        config(pattern="rewind", start_pn=2, count=3)


def test_jump_above_the_32_bit_limit_is_rejected():
    with pytest.raises(ValueError, match="range"):
        config(pattern="jump", start_pn=0xFFFFFFFF, count=2)


def test_zero_is_not_a_valid_packet_number():
    with pytest.raises(ValueError, match="range"):
        config(pattern="repeat", start_pn=0, count=1)


def test_unknown_pattern_is_rejected():
    with pytest.raises(ValueError, match="pattern"):
        config(pattern="shuffle")


def test_count_outside_1_to_20_is_rejected():
    with pytest.raises(ValueError, match="count"):
        config(count=0)


def test_dry_run_builds_but_does_not_send():
    sent = []
    stats = pn.run_macsec_pn(
        config(dry_run=True, pattern="rewind"), threading.Event(), lambda _s: None,
        run=lambda *a, **k: None, send=capture(sent),
    )

    assert sent == []
    assert "10, 9, 8" in stats.status


def test_run_sends_frames_in_the_pattern_order():
    sent = []
    stats = pn.run_macsec_pn(
        config(pattern="rewind"), threading.Event(), lambda _s: None,
        run=lambda *a, **k: None, send=capture(sent),
    )

    assert stats.frames == 3
    assert [pn_of(frame) for _, frame in sent] == [10, 9, 8]
    assert all(frame.type == 0x88E5 for _, frame in sent)


def test_repeat_frames_carry_identical_sectags_in_the_pn_field():
    sent = []
    pn.run_macsec_pn(
        config(pattern="repeat", start_pn=5, count=2), threading.Event(), lambda _s: None,
        run=lambda *a, **k: None, send=capture(sent),
    )

    assert [pn_of(frame) for _, frame in sent] == [5, 5]


def test_stop_event_prevents_sending():
    sent = []
    stop = threading.Event()
    stop.set()
    stats = pn.run_macsec_pn(
        config(), stop, lambda _s: None, run=lambda *a, **k: None, send=capture(sent),
    )

    assert stats.frames == 0
    assert sent == []
