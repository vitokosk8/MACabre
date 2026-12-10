import threading

import pytest
from scapy.all import Ether
from scapy.layers.eap import EAP, EAPOL

from macabre.attacks import eap_evil_authenticator as eap
from macabre.attacks.eap_evil_authenticator import EapEvilAuthenticatorConfig

ATTACKER = "02:00:00:00:00:c0"
SUPPLICANT = "02:00:00:00:00:c1"
LINK_OUTPUT = f"2: eth9: <UP> mtu 1500 link/ether {ATTACKER} brd ff:ff:ff:ff:ff:ff"


def fake_run(argv):
    return LINK_OUTPUT


def config(**overrides):
    values = dict(iface="eth9", target_mac=SUPPLICANT, response_timeout=0.5)
    values.update(overrides)
    return EapEvilAuthenticatorConfig(**values)


def scripted_wait(*answers):
    queue = list(answers)

    def wait(iface, target_mac, timeout):
        return queue.pop(0) if queue else None

    return wait


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_request_goes_from_the_authenticator_to_the_supplicant():
    frame = eap.build_request(ATTACKER, SUPPLICANT, 1, 1)

    assert frame[Ether].src == ATTACKER
    assert frame[Ether].dst == SUPPLICANT
    assert frame[EAPOL].type == 0
    assert frame[EAP].code == 1
    assert frame[EAP].id == 1
    assert frame[EAP].type == 1


def test_run_asks_identity_then_the_method_and_records_both_answers():
    sent = []
    stats = eap.run_eap_evil_authenticator(
        config(identity_request_id=4, method_type=13),
        threading.Event(),
        lambda _s: None,
        run=fake_run,
        wait=scripted_wait((4, 1, b"alice"), (5, 13, b"\x00")),
        send=capture(sent),
    )

    assert [frame[EAP].type for _, frame in sent] == [1, 13]
    assert [frame[EAP].id for _, frame in sent] == [4, 5]
    assert stats.identity == "alice"
    assert stats.method_answer_type == 13
    assert stats.sender_mac == ATTACKER
    assert "type 13 request with EAP type 13" in stats.status


def test_no_identity_answer_stops_before_the_method_request():
    sent = []
    stats = eap.run_eap_evil_authenticator(
        config(), threading.Event(), lambda _s: None, run=fake_run,
        wait=scripted_wait(), send=capture(sent),
    )

    assert len(sent) == 1
    assert stats.identity is None
    assert "No EAP-Response/Identity" in stats.status


def test_identity_answered_but_no_method_answer_is_reported():
    sent = []
    stats = eap.run_eap_evil_authenticator(
        config(), threading.Event(), lambda _s: None, run=fake_run,
        wait=scripted_wait((1, 1, b"bob")), send=capture(sent),
    )

    assert len(sent) == 2
    assert stats.identity == "bob"
    assert stats.method_answer_type is None


def test_dry_run_sends_nothing():
    sent = []
    stats = eap.run_eap_evil_authenticator(
        config(dry_run=True), threading.Event(), lambda _s: None, run=fake_run,
        wait=scripted_wait(), send=capture(sent),
    )

    assert sent == []
    assert "Nothing sent" in stats.status


def test_stop_before_sending_sends_nothing():
    sent = []
    stop = threading.Event()
    stop.set()
    eap.run_eap_evil_authenticator(
        config(), stop, lambda _s: None, run=fake_run, wait=scripted_wait(), send=capture(sent)
    )

    assert sent == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"target_mac": "ff:ff:ff:ff:ff:ff"},
        {"identity_request_id": 256},
        {"identity_request_id": -1},
        {"method_type": 3},
        {"method_type": 255},
        {"response_timeout": 0},
        {"response_timeout": 11},
    ],
)
def test_invalid_configuration_is_rejected(overrides):
    with pytest.raises(ValueError):
        config(**overrides)
