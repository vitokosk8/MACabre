import threading

import pytest
from scapy.all import ARP, Dot1Q, Ether

from macabre.attacks import vlan_id_exhaustion as vie
from macabre.attacks.vlan_id_exhaustion import VlanIdExhaustionConfig

ATTACKER = "02:00:00:00:00:50"
LINK_OUTPUT = f"2: eth9: <UP> mtu 1500 link/ether {ATTACKER} brd ff:ff:ff:ff:ff:ff"


def fake_run(argv):
    return LINK_OUTPUT


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def config(**overrides):
    values = dict(iface="eth9", first_vlan=100, count=4, interval=0.05)
    values.update(overrides)
    return VlanIdExhaustionConfig(**values)


def test_run_covers_consecutive_vlans_from_first_vlan():
    assert config(first_vlan=100, count=4).vlans == (100, 101, 102, 103)


def test_probe_is_tagged_with_its_vlan_and_is_an_arp_request():
    frame = vie.build_probe(ATTACKER, 300, "192.0.2.1")

    assert frame[Ether].src == ATTACKER
    assert frame[Dot1Q].vlan == 300
    assert frame[ARP].op == 1
    assert frame[ARP].hwsrc == ATTACKER
    assert frame[ARP].pdst == "192.0.2.1"


def test_run_sends_one_probe_per_vlan_in_order():
    sent = []
    stats = vie.run_vlan_id_exhaustion(
        config(first_vlan=10, count=3), threading.Event(), lambda _s: None, run=fake_run, send=capture(sent)
    )

    assert [frame[Dot1Q].vlan for _, frame in sent] == [10, 11, 12]
    assert stats.sent == 3
    assert stats.sender_mac == ATTACKER
    assert all(iface == "eth9" for iface, _ in sent)


def test_dry_run_sends_nothing_and_names_the_range():
    sent = []
    stats = vie.run_vlan_id_exhaustion(
        config(dry_run=True, first_vlan=10, count=3), threading.Event(), lambda _s: None,
        run=fake_run, send=capture(sent),
    )

    assert sent == []
    assert "10 to 12" in stats.status
    assert "Nothing sent" in stats.status


def test_stop_event_ends_the_run_before_sending():
    sent = []
    stop = threading.Event()
    stop.set()
    stats = vie.run_vlan_id_exhaustion(config(), stop, lambda _s: None, run=fake_run, send=capture(sent))

    assert sent == []
    assert stats.sent == 0


@pytest.mark.parametrize(
    "overrides",
    [
        {"first_vlan": 0},
        {"first_vlan": 4095},
        {"count": 0},
        {"count": vie.MAX_VLANS_PER_RUN + 1},
        {"first_vlan": 4090, "count": 10},
        {"probe_ip": "not-an-ip"},
        {"interval": 0.01},
    ],
)
def test_invalid_configuration_is_rejected(overrides):
    with pytest.raises(ValueError):
        config(**overrides)


def test_last_vlan_of_the_range_may_be_4094():
    assert config(first_vlan=4091, count=4).vlans[-1] == 4094
