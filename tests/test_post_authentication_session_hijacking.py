import threading

import pytest
from scapy.all import ARP, Ether

from macabre.attacks import post_authentication_session_hijacking as hijack
from macabre.attacks.gratuitous_arp_spoofing import build_gratuitous_arp
from macabre.attacks.post_authentication_session_hijacking import SessionTakeoverConfig

VICTIM_MAC = "02:00:00:00:00:f0"
VICTIM_IP = "10.90.0.10"


def config(**overrides):
    values = dict(iface="eth9", victim_mac=VICTIM_MAC, victim_ip=VICTIM_IP, count=2, interval=0.001)
    values.update(overrides)
    return SessionTakeoverConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_config_accepts_a_valid_victim_and_defaults():
    cfg = config()

    assert cfg.count == 2
    assert cfg.dry_run is False


@pytest.mark.parametrize(
    "overrides",
    [
        {"victim_mac": "not-a-mac"},
        {"victim_mac": "01:00:5e:00:00:01"},  # multicast
        {"victim_ip": "10.90.0.300"},
        {"victim_ip": ""},
        {"count": 0},
        {"count": 21},
        {"interval": 0},
        {"interval": 11},
    ],
)
def test_config_rejects_invalid_values(overrides):
    with pytest.raises(ValueError):
        config(**overrides)


def test_announcement_carries_the_victim_mac_and_ip_in_both_ethernet_and_arp_fields():
    frame = build_gratuitous_arp(VICTIM_MAC, VICTIM_IP)

    assert frame[Ether].src == VICTIM_MAC
    assert frame[Ether].dst == "ff:ff:ff:ff:ff:ff"
    assert frame[ARP].hwsrc == VICTIM_MAC
    assert frame[ARP].psrc == VICTIM_IP
    assert frame[ARP].pdst == VICTIM_IP


def test_run_sends_count_announcements_from_the_victim_mac():
    sent = []
    stats = hijack.run_session_takeover(config(count=3), threading.Event(), lambda s: None, send=capture(sent))

    assert stats.frames == 3
    assert len(sent) == 3
    assert all(iface == "eth9" for iface, _ in sent)
    assert all(frame[Ether].src == VICTIM_MAC and frame[ARP].psrc == VICTIM_IP for _, frame in sent)
    assert "Check the switch" in stats.status


def test_stop_event_set_before_the_run_sends_nothing():
    sent = []
    stop = threading.Event()
    stop.set()

    stats = hijack.run_session_takeover(config(), stop, lambda s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0


def test_stop_event_set_during_the_run_stops_after_the_current_announcement():
    sent = []
    stop = threading.Event()

    def send_then_stop(frame, iface, verbose):
        sent.append(frame)
        stop.set()

    stats = hijack.run_session_takeover(config(count=5), stop, lambda s: None, send=send_then_stop)

    assert len(sent) == 1
    assert stats.frames == 1


def test_dry_run_sends_nothing_and_says_so():
    sent = []
    stats = hijack.run_session_takeover(config(dry_run=True), threading.Event(), lambda s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0
    assert "Nothing sent" in stats.status
