import threading

import pytest

from macabre.attacks import macsec_downgrade_fail_open as dg
from macabre.attacks.macsec_downgrade_fail_open import DowngradeConfig

SOURCE = "02:00:00:00:00:c0"


def config(**overrides):
    values = dict(iface="eth9", source_mac=SOURCE, count=2, interval=0.001)
    values.update(overrides)
    return DowngradeConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_plain_frame_has_chosen_ethertype_and_no_sectag():
    frame = dg.build_plain_frame(SOURCE, "ff:ff:ff:ff:ff:ff", 0x0800, b"probe")

    assert frame.type == 0x0800
    assert bytes(frame.payload.load) == b"probe"
    assert frame.dst == "ff:ff:ff:ff:ff:ff"


def test_macsec_ethertype_is_refused():
    with pytest.raises(ValueError, match="0x88E5"):
        config(ethertype=0x88E5)


def test_ethertype_below_0x0600_is_refused():
    with pytest.raises(ValueError, match="EtherType"):
        config(ethertype=0x0100)


def test_empty_payload_is_refused():
    with pytest.raises(ValueError, match="payload"):
        config(payload=b"")


def test_count_outside_1_to_20_is_refused():
    with pytest.raises(ValueError, match="count"):
        config(count=21)


def test_dry_run_builds_but_does_not_send():
    sent = []
    stats = dg.run_macsec_downgrade(
        config(dry_run=True), threading.Event(), lambda _s: None,
        run=lambda *a, **k: None, send=capture(sent),
    )

    assert sent == []
    assert "0x0800" in stats.status
    assert "Nothing sent" in stats.status


def test_run_sends_count_plain_frames_on_the_interface():
    sent = []
    stats = dg.run_macsec_downgrade(
        config(count=3, ethertype=0x88A8), threading.Event(), lambda _s: None,
        run=lambda *a, **k: None, send=capture(sent),
    )

    assert stats.frames == 3
    assert len(sent) == 3
    assert all(iface == "eth9" and frame.type == 0x88A8 for iface, frame in sent)


def test_stop_event_prevents_sending():
    sent = []
    stop = threading.Event()
    stop.set()
    stats = dg.run_macsec_downgrade(
        config(count=3), stop, lambda _s: None, run=lambda *a, **k: None, send=capture(sent),
    )

    assert stats.frames == 0
    assert sent == []
