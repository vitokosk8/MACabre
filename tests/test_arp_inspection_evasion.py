import threading

import pytest
from scapy.all import ARP, Dot1Q, Ether

from macabre.attacks import arp_inspection_evasion as aie
from macabre.attacks.arp_inspection_evasion import ArpInspectionEvasionConfig

ATTACKER = "02:00:00:00:00:30"
ATTACKER_IP = "10.95.0.30"
TARGET_IP = "10.95.0.1"
DECOY = "02:00:00:00:00:ee"
UNBOUND = "10.95.0.200"


def config(**overrides):
    values = dict(
        iface="eth9",
        sender_mac=ATTACKER,
        sender_ip=ATTACKER_IP,
        target_ip=TARGET_IP,
        interval=0.1,
    )
    values.update(overrides)
    return ArpInspectionEvasionConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def run(cfg, sent):
    return aie.run_arp_inspection_evasion(cfg, threading.Event(), lambda _s: None, send=capture(sent))


def test_request_is_a_consistent_broadcast_request():
    frame = aie.build_variant(config(), "request")

    assert frame[Ether].src == ATTACKER
    assert frame[Ether].dst == "ff:ff:ff:ff:ff:ff"
    assert frame[ARP].op == 1
    assert frame[ARP].hwsrc == ATTACKER
    assert frame[ARP].psrc == ATTACKER_IP
    assert frame[ARP].pdst == TARGET_IP


def test_reply_is_consistent_and_unsolicited():
    frame = aie.build_variant(config(), "reply")

    assert frame[ARP].op == 2
    assert frame[ARP].hwsrc == frame[Ether].src == ATTACKER
    assert frame[ARP].psrc == ATTACKER_IP


def test_mac_mismatch_differs_between_ethernet_and_arp_sender():
    frame = aie.build_variant(config(), "mac-mismatch")

    assert frame[Ether].src == ATTACKER
    assert frame[ARP].hwsrc == DECOY
    assert frame[Ether].src != frame[ARP].hwsrc


def test_unbound_ip_uses_the_configured_address_not_the_port_address():
    frame = aie.build_variant(config(unbound_ip=UNBOUND), "unbound-ip")

    assert frame[ARP].psrc == UNBOUND
    assert frame[ARP].hwsrc == ATTACKER
    assert frame[Ether].src == ATTACKER


def test_tagged_carries_arp_in_the_chosen_vlan():
    frame = aie.build_variant(config(vlan_id=200), "tagged")

    assert frame[Ether].type == 0x8100
    assert frame[Dot1Q].vlan == 200
    assert frame[Dot1Q].type == 0x0806
    assert frame[ARP].psrc == ATTACKER_IP


def test_unknown_variant_is_rejected():
    with pytest.raises(ValueError):
        aie.build_variant(config(), "bogus")


def test_run_sends_each_variant_in_the_order_given():
    sent = []
    cfg = config(variants=("tagged", "request"), frames_per_variant=2)
    stats = run(cfg, sent)

    assert [frame[ARP].op for _, frame in sent] == [1, 1, 1, 1]
    assert stats.sent == {"tagged": 2, "request": 2}
    assert all(iface == "eth9" for iface, _ in sent)


def test_run_uses_every_variant_by_default():
    sent = []
    stats = run(config(), sent)

    assert set(stats.sent) == set(aie.VARIANTS)
    assert all(count == 1 for count in stats.sent.values())
    assert len(sent) == len(aie.VARIANTS)


def test_dry_run_sends_nothing_and_says_so():
    sent = []
    stats = run(config(dry_run=True), sent)

    assert sent == []
    assert "Nothing sent" in stats.status


def test_stop_event_ends_the_run_early():
    sent = []
    stop = threading.Event()
    stop.set()
    stats = aie.run_arp_inspection_evasion(
        config(frames_per_variant=3), stop, lambda _s: None, send=capture(sent)
    )

    assert sent == []
    assert stats.sent == {variant: 0 for variant in aie.VARIANTS}


@pytest.mark.parametrize(
    "overrides",
    [
        {"sender_mac": "ff:ff:ff:ff:ff:ff"},
        {"sender_ip": "not-an-ip"},
        {"target_ip": "10.0.0"},
        {"unbound_ip": "300.1.1.1"},
        {"variants": ()},
        {"variants": ("request", "bogus")},
        {"vlan_id": 0},
        {"vlan_id": 4095},
        {"frames_per_variant": 0},
        {"frames_per_variant": aie.MAX_FRAMES_PER_VARIANT + 1},
        {"interval": 0.01},
    ],
)
def test_invalid_configuration_is_rejected(overrides):
    with pytest.raises(ValueError):
        config(**overrides)
