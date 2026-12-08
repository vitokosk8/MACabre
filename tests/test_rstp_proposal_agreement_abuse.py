import struct
import threading

import pytest
from scapy.all import Ether, Raw

from macabre.attacks import rstp_proposal_agreement_abuse as rpa
from macabre.attacks.rstp_proposal_agreement_abuse import RstpProposalAgreementConfig

ATTACKER = "02:00:00:00:00:60"
LINK_OUTPUT = f"2: eth9: <UP> mtu 1500 link/ether {ATTACKER} brd ff:ff:ff:ff:ff:ff"


def fake_run(argv):
    return LINK_OUTPUT


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def config(**overrides):
    values = dict(iface="eth9", mode="proposal", interval=0.5)
    values.update(overrides)
    return RstpProposalAgreementConfig(**values)


def bpdu(frame):
    return bytes(frame[Raw])[3:]  # skip the 3-byte LLC header


def test_frame_goes_to_the_stp_group_address_with_an_8023_length():
    frame = rpa.build_rstp_frame(ATTACKER, "proposal")

    assert frame[Ether].dst == "01:80:c2:00:00:00"
    assert frame[Ether].src == ATTACKER
    assert frame[Ether].type == len(bytes(frame[Raw]))


def test_body_is_a_version_2_rst_bpdu_of_36_bytes():
    body = bpdu(rpa.build_rstp_frame(ATTACKER, "proposal"))

    assert len(body) == 36
    protocol, version, bpdu_type = struct.unpack("!HBB", body[:4])
    assert protocol == 0
    assert version == 2
    assert bpdu_type == 0x02


def test_proposal_sets_the_proposal_flag_and_not_the_agreement_flag():
    flags = bpdu(rpa.build_rstp_frame(ATTACKER, "proposal"))[4]

    assert flags & rpa.FLAG_PROPOSAL
    assert not flags & rpa.FLAG_AGREEMENT
    assert (flags >> 2) & 0x3 == 3  # designated role


def test_agreement_sets_the_agreement_flag_and_forwarding():
    flags = bpdu(rpa.build_rstp_frame(ATTACKER, "agreement"))[4]

    assert flags & rpa.FLAG_AGREEMENT
    assert flags & rpa.FLAG_FORWARDING
    assert not flags & rpa.FLAG_PROPOSAL


def test_root_and_bridge_ids_use_the_chosen_priorities():
    body = bpdu(rpa.build_rstp_frame(ATTACKER, "proposal", root_priority=4096, bridge_priority=8192))

    # Root ID at 5-13 (priority, MAC), root path cost at 13-17, bridge ID at 17-25.
    root_priority = struct.unpack("!H", body[5:7])[0]
    bridge_priority = struct.unpack("!H", body[17:19])[0]
    assert root_priority == 4096
    assert bridge_priority == 8192
    assert body[19:25] == bytes.fromhex(ATTACKER.replace(":", ""))


def test_run_sends_the_chosen_count_on_the_interface():
    sent = []
    stats = rpa.run_rstp_proposal_agreement(
        config(count=2, mode="agreement", interval=0.5),
        threading.Event(),
        lambda _s: None,
        run=fake_run,
        send=capture(sent),
    )

    assert stats.frames == 2
    assert stats.sender_mac == ATTACKER
    assert all(iface == "eth9" for iface, _ in sent)
    assert bpdu(sent[0][1])[4] & rpa.FLAG_AGREEMENT


def test_dry_run_sends_nothing():
    sent = []
    stats = rpa.run_rstp_proposal_agreement(
        config(dry_run=True), threading.Event(), lambda _s: None, run=fake_run, send=capture(sent)
    )

    assert sent == []
    assert "Nothing sent" in stats.status


@pytest.mark.parametrize(
    "overrides",
    [
        {"mode": "bogus"},
        {"root_priority": 100},
        {"bridge_priority": 61441},
        {"root_mac": "ff:ff:ff:ff:ff:ff"},
        {"port_id": 0x10000},
        {"count": -1},
        {"interval": 0.1},
    ],
)
def test_invalid_configuration_is_rejected(overrides):
    with pytest.raises(ValueError):
        config(**overrides)
