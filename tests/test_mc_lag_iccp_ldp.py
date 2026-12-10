import struct

import pytest

from macabre.attacks import mc_lag_iccp_ldp as ldp
from macabre.attacks.mc_lag_iccp_rg_connect import RgConnect, decode_rg_connect

LSR = "192.0.2.1"
PEER = "192.0.2.2"


def test_pdu_header_is_version_1_and_length_excludes_version_and_length():
    raw = ldp.encode_ldp_pdu(LSR, 0, b"\x01\x02")

    assert raw[0:2] == b"\x00\x01"
    assert struct.unpack(">H", raw[2:4])[0] == len(raw) - 4
    assert raw[4:8] == bytes([192, 0, 2, 1])
    assert raw[8:10] == b"\x00\x00"


def test_pdu_round_trip_keeps_lsr_id_label_space_and_messages():
    raw = ldp.encode_keepalive(LSR, 5, 9)

    pdu = ldp.decode_ldp_pdu(raw)

    assert pdu.lsr_id == LSR
    assert pdu.label_space == 5
    assert pdu.messages == (ldp.LdpMessage(ldp.MSG_KEEPALIVE, 9, b""),)


def test_decode_rejects_wrong_version():
    raw = bytearray(ldp.encode_keepalive(LSR, 0, 1))
    raw[1] = 2

    with pytest.raises(ValueError, match="version"):
        ldp.decode_ldp_pdu(bytes(raw))


def test_decode_rejects_length_mismatch():
    raw = ldp.encode_keepalive(LSR, 0, 1) + b"\x00"

    with pytest.raises(ValueError, match="length"):
        ldp.decode_ldp_pdu(raw)


def test_keepalive_has_type_0201_and_no_parameters():
    raw = ldp.encode_keepalive(LSR, 0, 0x11223344)
    pdu = ldp.decode_ldp_pdu(raw)

    assert pdu.messages[0].msg_type == 0x0201
    assert pdu.messages[0].message_id == 0x11223344
    assert pdu.messages[0].body == b""
    assert raw[10:12] == b"\x02\x01"  # U-bit clear, type 0x0201
    assert raw[12:14] == b"\x00\x04"  # length counts only the Message ID


def test_common_hello_is_type_0400_with_hold_time_and_flags():
    tlv = ldp.encode_common_hello(15, targeted=True, request_targeted=False)

    assert tlv == b"\x04\x00\x00\x04\x00\x0f\x80\x00"


def test_common_hello_request_targeted_sets_only_the_r_bit():
    tlv = ldp.encode_common_hello(15, targeted=False, request_targeted=True)

    assert tlv[6:8] == b"\x40\x00"


def test_hello_carries_transport_address_when_given():
    raw = ldp.encode_hello(LSR, 0, 1, 15, transport=LSR)
    body = ldp.decode_ldp_pdu(raw).messages[0].body

    assert body[0:2] == b"\x04\x00"
    assert body[8:10] == b"\x04\x01"
    assert body[12:16] == bytes([192, 0, 2, 1])


def test_common_session_tlv_is_type_0500_length_14_with_receiver_identifier():
    tlv = ldp.encode_common_session(PEER, 3, keepalive_time=30, max_pdu=4096)

    assert tlv[0:4] == b"\x05\x00\x00\x0e"
    assert tlv[4:6] == b"\x00\x01"  # protocol version
    assert tlv[6:8] == b"\x00\x1e"  # KeepAlive time 30
    assert tlv[8:9] == b"\x00"  # A and D clear
    assert tlv[10:12] == b"\x10\x00"  # max PDU 4096
    assert tlv[12:16] == bytes([192, 0, 2, 2])
    assert tlv[16:18] == b"\x00\x03"


def test_common_session_rejects_zero_keepalive():
    with pytest.raises(ValueError, match="KeepAlive"):
        ldp.encode_common_session(PEER, 0, keepalive_time=0)


def test_iccp_capability_tlv_is_type_0700_with_s_bit_set():
    assert ldp.encode_iccp_capability(True) == b"\x07\x00\x00\x01\x80"


def test_iccp_capability_withdrawal_clears_s_bit():
    assert ldp.encode_iccp_capability(False) == b"\x07\x00\x00\x01\x00"


def test_init_message_carries_session_then_iccp_capability():
    raw = ldp.encode_init(LSR, 0, 7, PEER, 0, keepalive_time=30)
    message = ldp.decode_ldp_pdu(raw).messages[0]

    assert message.msg_type == ldp.MSG_INIT
    assert message.message_id == 7
    assert message.body[0:2] == b"\x05\x00"
    assert message.body[-5:] == b"\x07\x00\x00\x01\x80"


def test_init_without_iccp_omits_capability():
    raw = ldp.encode_init(LSR, 0, 7, PEER, 0, keepalive_time=30, advertise_iccp=False)
    body = ldp.decode_ldp_pdu(raw).messages[0].body

    assert len(body) == 18


def test_capability_message_is_type_0202_with_iccp_tlv():
    raw = ldp.encode_capability(LSR, 0, 8)
    message = ldp.decode_ldp_pdu(raw).messages[0]

    assert message.msg_type == ldp.MSG_CAPABILITY
    assert message.body == b"\x07\x00\x00\x01\x80"


def test_rg_connect_inside_pdu_decodes_back_to_the_same_message():
    original = RgConnect(rg_id=7, sender_name="pe-a", message_id=0x01020304)

    raw = ldp.encode_iccp_rg_connect(LSR, 0, original)
    pdu = ldp.decode_ldp_pdu(raw)
    message = pdu.messages[0]

    assert message.msg_type == 0x0700
    assert decode_rg_connect(raw[10:]) == original


def test_encode_rejects_bad_lsr_id():
    with pytest.raises(ValueError):
        ldp.encode_keepalive("not-an-ip", 0, 1)


def test_encode_rejects_label_space_out_of_range():
    with pytest.raises(ValueError, match="Label space"):
        ldp.encode_ldp_pdu(LSR, 0x10000, b"")
