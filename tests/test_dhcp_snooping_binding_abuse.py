import threading

import pytest
from scapy.all import BOOTP, DHCP, IP, UDP, Ether

from macabre.attacks import dhcp_snooping_binding_abuse as dsb
from macabre.attacks.dhcp_snooping_binding_abuse import DhcpSnoopingBindingAbuseConfig

ATTACKER = "02:00:00:00:00:90"
LINK_OUTPUT = f"2: eth9: <UP> mtu 1500 link/ether {ATTACKER} brd ff:ff:ff:ff:ff:ff"
CLIENT_MAC = "02:00:00:00:00:80"
CLIENT_IP = "10.96.0.50"
SERVER_IP = "10.96.0.1"


class FixedRng:
    def getrandbits(self, _bits):
        return 0x1234


def fake_run(argv):
    return LINK_OUTPUT


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def config(**overrides):
    values = dict(iface="eth9", mode="request", client_mac=CLIENT_MAC, client_ip=CLIENT_IP,
                  server_ip=SERVER_IP, interval=0.2)
    values.update(overrides)
    return DhcpSnoopingBindingAbuseConfig(**values)


def option(frame, name):
    return next(value for key, value in frame[DHCP].options if key == name)


def test_request_writes_the_chosen_client_mac_and_requests_the_address():
    frame = dsb.build_message(config(mode="request"), ATTACKER, 7)

    assert frame[Ether].src == ATTACKER               # this port's MAC
    assert frame[BOOTP].chaddr[:6] == bytes.fromhex(CLIENT_MAC.replace(":", ""))  # the chosen client MAC
    assert frame[UDP].dport == 67
    assert option(frame, "message-type") == "request"
    assert option(frame, "requested_addr") == CLIENT_IP
    assert option(frame, "server_id") == SERVER_IP


def test_release_carries_the_client_address_in_ciaddr():
    frame = dsb.build_message(config(mode="release"), ATTACKER, 7)

    assert frame[BOOTP].ciaddr == CLIENT_IP
    assert frame[IP].src == CLIENT_IP
    assert frame[BOOTP].chaddr[:6] == bytes.fromhex(CLIENT_MAC.replace(":", ""))
    assert option(frame, "message-type") == "release"


def test_run_sends_the_chosen_number_of_messages():
    sent = []
    stats = dsb.run_dhcp_snooping_binding_abuse(
        config(count=3), threading.Event(), lambda _s: None, run=fake_run, rng=FixedRng(), send=capture(sent)
    )

    assert stats.sent == 3
    assert stats.sender_mac == ATTACKER
    assert all(iface == "eth9" for iface, _ in sent)
    assert all(option(frame, "message-type") == "request" for _, frame in sent)


def test_dry_run_names_the_message_and_sends_nothing():
    sent = []
    stats = dsb.run_dhcp_snooping_binding_abuse(
        config(dry_run=True, mode="release"), threading.Event(), lambda _s: None,
        run=fake_run, rng=FixedRng(), send=capture(sent),
    )

    assert sent == []
    assert "DHCPRELEASE" in stats.status
    assert "Nothing sent" in stats.status


def test_stop_event_ends_the_run_before_sending():
    sent = []
    stop = threading.Event()
    stop.set()
    stats = dsb.run_dhcp_snooping_binding_abuse(
        config(count=5), stop, lambda _s: None, run=fake_run, rng=FixedRng(), send=capture(sent)
    )

    assert sent == []
    assert stats.sent == 0


@pytest.mark.parametrize(
    "overrides",
    [
        {"mode": "bogus"},
        {"client_mac": "ff:ff:ff:ff:ff:ff"},
        {"client_ip": "not-an-ip"},
        {"server_ip": "300.1.1.1"},
        {"count": 0},
        {"count": dsb.MAX_MESSAGES + 1},
        {"interval": 0.01},
    ],
)
def test_invalid_configuration_is_rejected(overrides):
    with pytest.raises(ValueError):
        config(**overrides)
