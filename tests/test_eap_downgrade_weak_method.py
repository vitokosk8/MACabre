import threading

import pytest
from scapy.all import Ether
from scapy.layers.eap import EAP, EAPOL

from macabre.attacks import eap_downgrade_weak_method as eap
from macabre.attacks.eap_downgrade_weak_method import EapDowngradeConfig

SUPPLICANT = "02:00:00:00:00:b0"


def config(**overrides):
    values = dict(iface="eth9", source_mac=SUPPLICANT, response_timeout=0.5)
    values.update(overrides)
    return EapDowngradeConfig(**values)


def scripted_wait(*answers):
    """A `wait` that returns the scripted answers in order: identity first, then the method proposal."""
    queue = list(answers)

    def wait(iface, mac, want_identity, timeout):
        return queue.pop(0) if queue else None

    return wait


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_nak_is_an_eap_response_of_type_3_carrying_the_desired_method():
    frame = eap.build_nak(SUPPLICANT, 9, 4)

    assert frame[Ether].src == SUPPLICANT
    assert frame[EAP].code == 2
    assert frame[EAP].id == 9
    assert frame[EAP].type == 3
    assert bytes(frame[EAP].payload) == b"\x04"
    assert bytes(frame)[23:] == b"\x04"  # on the wire, after Ethernet (14), EAPOL (4) and EAP header (5)


def test_request_matching_separates_identity_from_method_requests():
    identity = Ether(dst=SUPPLICANT) / EAPOL(version=2, type=0) / EAP(code=1, id=1, type=1)
    method = Ether(dst=SUPPLICANT) / EAPOL(version=2, type=0) / EAP(code=1, id=2, type=13)

    assert eap.is_request_for(identity, SUPPLICANT, want_identity=True)
    assert not eap.is_request_for(identity, SUPPLICANT, want_identity=False)
    assert eap.is_request_for(method, SUPPLICANT, want_identity=False)
    assert not eap.is_request_for(method, SUPPLICANT, want_identity=True)


def test_full_exchange_answers_identity_then_naks_the_proposal():
    sent = []
    stats = eap.run_eap_downgrade(
        config(identity="alice", desired_method=4),
        threading.Event(),
        lambda _s: None,
        wait=scripted_wait((7, 1), (9, 13)),
        send=capture(sent),
    )

    assert stats.identity_requests == 1
    assert stats.method_proposed == 13
    assert stats.nak_sent is True
    # EAPOL-Start, the identity response, then the Nak.
    assert len(sent) == 3
    identity_response = sent[1][1]
    assert identity_response[EAP].id == 7
    assert identity_response[EAP].type == 1
    assert bytes(identity_response[EAP].payload) == b"alice"
    nak = sent[2][1]
    assert nak[EAP].id == 9
    assert nak[EAP].type == 3
    assert bytes(nak[EAP].payload) == b"\x04"


def test_no_identity_request_stops_before_any_nak():
    sent = []
    stats = eap.run_eap_downgrade(
        config(), threading.Event(), lambda _s: None, wait=scripted_wait(), send=capture(sent)
    )

    assert stats.nak_sent is False
    assert "No EAP-Request/Identity" in stats.status
    assert len(sent) == 1  # only the EAPOL-Start


def test_no_method_proposal_sends_no_nak():
    sent = []
    stats = eap.run_eap_downgrade(
        config(), threading.Event(), lambda _s: None, wait=scripted_wait((7, 1)), send=capture(sent)
    )

    assert stats.nak_sent is False
    assert "Nothing to downgrade" in stats.status
    assert len(sent) == 2  # EAPOL-Start and the identity response


def test_dry_run_sends_nothing():
    sent = []
    stats = eap.run_eap_downgrade(
        config(dry_run=True), threading.Event(), lambda _s: None, wait=scripted_wait(), send=capture(sent)
    )

    assert sent == []
    assert "Nothing sent" in stats.status


@pytest.mark.parametrize(
    "overrides",
    [
        {"source_mac": "ff:ff:ff:ff:ff:ff"},
        {"identity": ""},
        {"identity": "x" * 65},
        {"desired_method": 3},
        {"desired_method": 255},
        {"response_timeout": 0},
        {"response_timeout": 11},
    ],
)
def test_invalid_configuration_is_rejected(overrides):
    with pytest.raises(ValueError):
        config(**overrides)
