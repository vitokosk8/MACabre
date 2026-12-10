import threading

import pytest
from scapy.all import Ether

from macabre.attacks import cfm_802_1ag_spoofing as cfm
from macabre.attacks.cfm_802_1ag_spoofing import CfmCcmConfig

SOURCE = "02:00:00:00:00:c0"
SOURCE_BYTES = bytes.fromhex("0200000000c0")
MAID = "md-lab"


def config(**overrides):
    values = dict(iface="eth9", md_level=5, mep_id=12, maid=MAID, source_mac=SOURCE, count=2, interval=0.001)
    values.update(overrides)
    return CfmCcmConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_pdu_is_75_octets_with_header_fields_where_the_standard_puts_them():
    pdu = cfm.build_ccm_pdu(5, 12, MAID, rdi=False, period=4)

    assert len(pdu) == 75
    assert pdu[0] == (5 << 5) | 0  # MD level in the top 3 bits, version 0
    assert pdu[1] == 0x01  # opcode: CCM
    assert pdu[2] == 0x04  # flags: RDI clear, period 4
    assert pdu[3] == 70  # first TLV offset
    assert pdu[4:8] == bytes(4)  # sequence number
    assert pdu[8:10] == b"\x00\x0c"  # MEP ID 12, 13 bits in 2 octets
    assert pdu[74] == 0x00  # end TLV, the first TLV position after the 70-octet offset


def test_meg_id_is_48_octets_with_format_length_and_name():
    field = cfm.build_meg_id(MAID)

    assert len(field) == 48
    assert field[0] == cfm.MEG_ID_FORMAT_CHARACTER
    assert field[1] == len(MAID)
    assert field[2 : 2 + len(MAID)] == MAID.encode()
    assert field[2 + len(MAID) :] == bytes(48 - 2 - len(MAID))


def test_reserved_octets_are_zero_between_the_meg_id_and_the_end_tlv():
    pdu = cfm.build_ccm_pdu(5, 12, MAID, rdi=False, period=4)

    assert pdu[58:74] == bytes(16)


def test_rdi_flag_sets_bit_8_and_period_stays_in_bits_1_to_3():
    pdu = cfm.build_ccm_pdu(5, 12, MAID, rdi=True, period=6)

    assert pdu[2] == 0x80 | 0x06


def test_frame_goes_to_the_multicast_address_for_its_md_level_with_ethertype_0x8902():
    raw = bytes(cfm.build_ccm_frame(SOURCE, 5, 12, MAID, rdi=False, period=4))

    assert raw[0:6] == bytes.fromhex("0180c2000035")  # 01:80:c2:00:00:3X, X = 5
    assert raw[6:12] == SOURCE_BYTES
    assert raw[12:14] == b"\x89\x02"
    assert raw[14:] == cfm.build_ccm_pdu(5, 12, MAID, rdi=False, period=4)


def test_destination_follows_the_md_level():
    frame = cfm.build_ccm_frame(SOURCE, 0, 1, MAID, rdi=False, period=4)

    assert frame[Ether].dst == "01:80:c2:00:00:30"


@pytest.mark.parametrize(
    "overrides",
    [
        {"md_level": 8},
        {"md_level": -1},
        {"mep_id": 0},
        {"mep_id": 0x2000},
        {"maid": ""},
        {"maid": "x" * 47},
        {"maid": "tab\there"},
        {"period": 8},
        {"source_mac": "not-a-mac"},
        {"count": 0},
        {"count": 21},
        {"interval": 0},
        {"interval": 11},
    ],
)
def test_config_rejects_invalid_values(overrides):
    with pytest.raises(ValueError):
        config(**overrides)


def test_run_sends_count_ccms_from_the_source_mac():
    sent = []
    stats = cfm.run_cfm_ccm(config(count=3), threading.Event(), lambda s: None, send=capture(sent))

    assert stats.frames == 3
    assert len(sent) == 3
    assert all(iface == "eth9" for iface, _ in sent)
    assert all(bytes(frame)[6:12] == SOURCE_BYTES for _, frame in sent)
    assert "mismerge" in stats.status


def test_stop_event_set_before_the_run_sends_nothing():
    sent = []
    stop = threading.Event()
    stop.set()

    stats = cfm.run_cfm_ccm(config(), stop, lambda s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0


def test_dry_run_sends_nothing_and_says_so():
    sent = []
    stats = cfm.run_cfm_ccm(config(dry_run=True), threading.Event(), lambda s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0
    assert "Nothing sent" in stats.status
