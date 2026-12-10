import threading

import pytest
from scapy.all import Ether
from scapy.layers.eap import EAP, EAPOL

from macabre.attacks import nac_vlan_assignment_abuse as nac
from macabre.attacks.nac_vlan_assignment_abuse import NacVlanProbeConfig

SUPPLICANT = "02:00:00:00:00:d0"
AUTHENTICATOR = "02:00:00:00:00:d1"


def config(**overrides):
    values = dict(iface="eth9", source_mac=SUPPLICANT, identities=("guest",), response_timeout=0.5)
    values.update(overrides)
    return NacVlanProbeConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append(frame)


def scripted(identifiers, outcomes):
    """Waits that return the scripted identifiers and outcomes in order; the outcome wait runs `before`."""
    ids, outs = list(identifiers), list(outcomes)

    def wait_identity(iface, mac, timeout, before=None):
        return ids.pop(0) if ids else None

    def wait_outcome(iface, mac, timeout, before=None):
        if before is not None:
            before()
        return outs.pop(0) if outs else None

    return wait_identity, wait_outcome


def test_config_has_defaults_and_accepts_several_identities():
    cfg = config(identities=("guest", "contractor"))

    assert cfg.identities == ("guest", "contractor")
    assert cfg.dry_run is False


@pytest.mark.parametrize(
    "overrides",
    [
        {"source_mac": "not-a-mac"},
        {"identities": ()},
        {"identities": tuple(f"user{i}" for i in range(21))},
        {"identities": ("",)},
        {"identities": ("x" * 65,)},
        {"response_timeout": 0},
        {"response_timeout": 11},
    ],
)
def test_config_rejects_invalid_values(overrides):
    with pytest.raises(ValueError):
        config(**overrides)


def test_identity_request_filter_matches_only_identity_requests_to_the_supplicant():
    request = Ether(dst=SUPPLICANT) / EAPOL(version=2, type=0) / EAP(code=1, id=4, type=1)
    success = Ether(dst=SUPPLICANT) / EAPOL(version=2, type=0) / EAP(code=3, id=4)

    assert nac.is_identity_request_for(request, SUPPLICANT)
    assert not nac.is_identity_request_for(request, AUTHENTICATOR)
    assert not nac.is_identity_request_for(success, SUPPLICANT)


def test_outcome_filter_accepts_success_failure_and_method_requests_only():
    success = Ether(dst=SUPPLICANT) / EAPOL(version=2, type=0) / EAP(code=3, id=1)
    failure = Ether(dst=SUPPLICANT) / EAPOL(version=2, type=0) / EAP(code=4, id=1)
    method = Ether(dst=SUPPLICANT) / EAPOL(version=2, type=0) / EAP(code=1, id=2, type=13)
    identity = Ether(dst=SUPPLICANT) / EAPOL(version=2, type=0) / EAP(code=1, id=1, type=1)

    assert nac.is_outcome_for(success, SUPPLICANT)
    assert nac.is_outcome_for(failure, SUPPLICANT)
    assert nac.is_outcome_for(method, SUPPLICANT)
    assert not nac.is_outcome_for(identity, SUPPLICANT)
    assert not nac.is_outcome_for(success, AUTHENTICATOR)


def test_outcome_names_match_the_packet():
    success = Ether(dst=SUPPLICANT) / EAPOL(version=2, type=0) / EAP(code=3, id=1)
    failure = Ether(dst=SUPPLICANT) / EAPOL(version=2, type=0) / EAP(code=4, id=1)
    method = Ether(dst=SUPPLICANT) / EAPOL(version=2, type=0) / EAP(code=1, id=2, type=13)

    assert nac.outcome_of(success) == nac.OUTCOME_SUCCESS
    assert nac.outcome_of(failure) == nac.OUTCOME_FAILURE
    assert nac.outcome_of(method) == "method requested (EAP type 13)"


def test_each_identity_gets_a_start_then_its_identity_response_in_order():
    sent = []
    wait_identity, wait_outcome = scripted([7, 8], [nac.OUTCOME_SUCCESS, nac.OUTCOME_FAILURE])

    nac.run_nac_vlan_probe(
        config(identities=("guest", "contractor")),
        threading.Event(),
        lambda s: None,
        wait_identity=wait_identity,
        wait_outcome=wait_outcome,
        send=capture(sent),
    )

    assert [f[EAPOL].type for f in sent if f.haslayer(EAPOL) and not f.haslayer(EAP)] == [1, 1]
    responses = [f for f in sent if f.haslayer(EAP) and f[EAP].code == 2]
    assert [f[EAP].id for f in responses] == [7, 8]
    assert bytes(responses[0])[23:] == b"guest"
    assert bytes(responses[1])[23:] == b"contractor"


def test_results_record_each_identity_with_its_outcome():
    sent = []
    wait_identity, wait_outcome = scripted([1, 2, 3], [nac.OUTCOME_SUCCESS, nac.OUTCOME_FAILURE, "method requested (EAP type 13)"])

    stats = nac.run_nac_vlan_probe(
        config(identities=("guest", "contractor", "staff")),
        threading.Event(),
        lambda s: None,
        wait_identity=wait_identity,
        wait_outcome=wait_outcome,
        send=capture(sent),
    )

    assert stats.results == [
        ("guest", nac.OUTCOME_SUCCESS),
        ("contractor", nac.OUTCOME_FAILURE),
        ("staff", "method requested (EAP type 13)"),
    ]
    assert "EAP-Success for: guest" in stats.status
    assert "Read the VLAN" in stats.status


def test_missing_identity_request_is_recorded_and_the_next_identity_still_runs():
    sent = []
    wait_identity, wait_outcome = scripted([None, 5], [nac.OUTCOME_SUCCESS])

    stats = nac.run_nac_vlan_probe(
        config(identities=("silent", "guest")),
        threading.Event(),
        lambda s: None,
        wait_identity=wait_identity,
        wait_outcome=wait_outcome,
        send=capture(sent),
    )

    assert stats.results == [("silent", nac.OUTCOME_NONE), ("guest", nac.OUTCOME_SUCCESS)]
    assert len([f for f in sent if f.haslayer(EAP) and f[EAP].code == 2]) == 1


def test_missing_outcome_is_recorded_as_no_answer():
    sent = []
    wait_identity, wait_outcome = scripted([3], [None])

    stats = nac.run_nac_vlan_probe(
        config(),
        threading.Event(),
        lambda s: None,
        wait_identity=wait_identity,
        wait_outcome=wait_outcome,
        send=capture(sent),
    )

    assert stats.results == [("guest", nac.OUTCOME_NONE)]


def test_stop_event_set_before_the_run_sends_nothing():
    sent = []
    stop = threading.Event()
    stop.set()
    wait_identity, wait_outcome = scripted([1], [nac.OUTCOME_SUCCESS])

    stats = nac.run_nac_vlan_probe(
        config(),
        stop,
        lambda s: None,
        wait_identity=wait_identity,
        wait_outcome=wait_outcome,
        send=capture(sent),
    )

    assert sent == []
    assert stats.results == []


def test_dry_run_sends_nothing_and_says_so():
    sent = []
    stats = nac.run_nac_vlan_probe(
        config(dry_run=True, identities=("guest", "contractor")),
        threading.Event(),
        lambda s: None,
        send=capture(sent),
    )

    assert sent == []
    assert stats.results == []
    assert "Nothing sent" in stats.status
