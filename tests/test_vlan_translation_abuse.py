import threading

import pytest
from scapy.all import ARP, Dot1Q, Ether

from macabre.attacks import vlan_translation_abuse as vta
from macabre.attacks.vlan_translation_abuse import VlanTranslationAbuseConfig

ATTACKER = "02:00:00:00:00:40"
LINK_OUTPUT = f"2: eth9: <UP> mtu 1500 link/ether {ATTACKER} brd ff:ff:ff:ff:ff:ff"


def fake_run(argv):
    return LINK_OUTPUT


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def config(**overrides):
    values = dict(iface="eth9", source_vlans=(10, 20), interval=0.1)
    values.update(overrides)
    return VlanTranslationAbuseConfig(**values)


def test_probe_is_tagged_with_its_source_vlan():
    frame = vta.build_probe(ATTACKER, 20, "192.0.2.1")

    assert frame[Ether].src == ATTACKER
    assert frame[Ether].dst == "ff:ff:ff:ff:ff:ff"
    assert frame[Dot1Q].vlan == 20
    assert frame[ARP].op == 1
    assert frame[ARP].hwsrc == ATTACKER
    assert frame[ARP].pdst == "192.0.2.1"


def test_run_sends_each_vlan_in_the_order_given():
    sent = []
    stats = vta.run_vlan_translation_abuse(
        config(source_vlans=(30, 10), frames_per_vlan=2),
        threading.Event(),
        lambda _s: None,
        run=fake_run,
        send=capture(sent),
    )

    vlans = [frame[Dot1Q].vlan for _, frame in sent]
    assert vlans == [30, 30, 10, 10]
    assert stats.sent == {30: 2, 10: 2}
    assert stats.sender_mac == ATTACKER
    assert all(iface == "eth9" for iface, _ in sent)


def test_dry_run_sends_nothing():
    sent = []
    stats = vta.run_vlan_translation_abuse(
        config(dry_run=True), threading.Event(), lambda _s: None, run=fake_run, send=capture(sent)
    )

    assert sent == []
    assert "Nothing sent" in stats.status


def test_stop_event_ends_the_run_before_sending():
    sent = []
    stop = threading.Event()
    stop.set()
    stats = vta.run_vlan_translation_abuse(
        config(frames_per_vlan=3), stop, lambda _s: None, run=fake_run, send=capture(sent)
    )

    assert sent == []
    assert stats.sent == {10: 0, 20: 0}


@pytest.mark.parametrize(
    "overrides",
    [
        {"source_vlans": ()},
        {"source_vlans": (0,)},
        {"source_vlans": (4095,)},
        {"source_vlans": (10, 10)},
        {"source_vlans": tuple(range(1, vta.MAX_SOURCE_VLANS + 2))},
        {"probe_ip": "not-an-ip"},
        {"frames_per_vlan": 0},
        {"frames_per_vlan": vta.MAX_FRAMES_PER_VLAN + 1},
        {"interval": 0.01},
    ],
)
def test_invalid_configuration_is_rejected(overrides):
    with pytest.raises(ValueError):
        config(**overrides)
