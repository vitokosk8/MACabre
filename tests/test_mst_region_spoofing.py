import struct
import threading

import pytest
from scapy.all import Ether, Raw

from macabre.attacks import mst_region_spoofing as mst
from macabre.attacks.mst_region_spoofing import MstRegionSpoofingConfig

ATTACKER = "02:00:00:00:00:70"
LINK_OUTPUT = f"2: eth9: <UP> mtu 1500 link/ether {ATTACKER} brd ff:ff:ff:ff:ff:ff"
DIGEST = bytes(range(16))


def fake_run(argv):
    return LINK_OUTPUT


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def config(**overrides):
    values = dict(iface="eth9", region_name="LAB-REGION", revision=5, digest_hex=DIGEST.hex(), interval=0.5)
    values.update(overrides)
    return MstRegionSpoofingConfig(**values)


def body_of(frame):
    return bytes(frame[Raw])[3:]  # skip the 3-byte LLC header


def test_frame_goes_to_the_stp_group_address():
    frame = mst.build_mst_frame(ATTACKER, "LAB-REGION", 5, DIGEST)

    assert frame[Ether].dst == "01:80:c2:00:00:00"
    assert frame[Ether].src == ATTACKER
    assert frame[Ether].type == len(bytes(frame[Raw]))


def test_body_is_a_version_3_mst_bpdu_of_102_bytes():
    body = body_of(mst.build_mst_frame(ATTACKER, "LAB-REGION", 5, DIGEST))

    assert len(body) == 102
    assert body[2] == 3      # version
    assert body[3] == 0x02   # BPDU type


def test_version_3_length_covers_the_config_and_cist_fields():
    body = body_of(mst.build_mst_frame(ATTACKER, "LAB-REGION", 5, DIGEST))

    assert struct.unpack("!H", body[36:38])[0] == 64


def test_config_identifier_carries_name_revision_and_digest():
    body = body_of(mst.build_mst_frame(ATTACKER, "LAB-REGION", 5, DIGEST))

    assert body[38] == 0                                         # format selector
    assert body[39:71].rstrip(b"\x00") == b"LAB-REGION"          # region name, NUL padded
    assert len(body[39:71]) == 32
    assert struct.unpack("!H", body[71:73])[0] == 5               # revision level
    assert body[73:89] == DIGEST                                  # configuration digest


def test_region_name_is_padded_not_truncated_below_32_bytes():
    config_id = mst.mst_config_id("R", 0, bytes(16))

    assert len(config_id) == 51
    assert config_id[1:33] == b"R" + b"\x00" * 31


def test_run_sends_the_chosen_count_on_the_interface():
    sent = []
    stats = mst.run_mst_region_spoofing(
        config(count=2), threading.Event(), lambda _s: None, run=fake_run, send=capture(sent)
    )

    assert stats.frames == 2
    assert stats.sender_mac == ATTACKER
    assert all(iface == "eth9" for iface, _ in sent)


def test_dry_run_names_the_region_and_sends_nothing():
    sent = []
    stats = mst.run_mst_region_spoofing(
        config(dry_run=True), threading.Event(), lambda _s: None, run=fake_run, send=capture(sent)
    )

    assert sent == []
    assert "LAB-REGION" in stats.status
    assert "Nothing sent" in stats.status


@pytest.mark.parametrize(
    "overrides",
    [
        {"region_name": ""},
        {"region_name": "x" * 33},
        {"revision": -1},
        {"revision": 65536},
        {"digest_hex": "zz" * 16},
        {"digest_hex": "00" * 15},
        {"root_priority": 100},
        {"bridge_priority": 61441},
        {"root_mac": "ff:ff:ff:ff:ff:ff"},
        {"count": -1},
        {"interval": 0.1},
    ],
)
def test_invalid_configuration_is_rejected(overrides):
    with pytest.raises(ValueError):
        config(**overrides)
