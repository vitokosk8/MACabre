import struct

import pytest

from macabre.attacks import mc_lag_iccp_rg_connect as iccp
from macabre.attacks.mc_lag_iccp_rg_connect import RgConnect


def message(**overrides):
    values = dict(rg_id=7, sender_name="pe-a", message_id=0x01020304)
    values.update(overrides)
    return RgConnect(**values)


def test_header_is_rg_connect_type_with_u_bit_clear_and_length_from_message_id_on():
    raw = iccp.encode_rg_connect(message())

    assert raw[0:2] == b"\x07\x00"  # U-bit clear, type 0x0700
    assert struct.unpack(">H", raw[2:4])[0] == len(raw) - 4


def test_message_id_follows_the_header():
    raw = iccp.encode_rg_connect(message())

    assert raw[4:8] == b"\x01\x02\x03\x04"


def test_rg_id_tlv_is_type_5_length_4_with_the_group_id():
    raw = iccp.encode_rg_connect(message(rg_id=0xAABBCCDD))

    assert raw[8:12] == b"\x00\x05\x00\x04"
    assert raw[12:16] == b"\xaa\xbb\xcc\xdd"


def test_sender_name_tlv_is_type_1_with_the_utf8_name_and_no_terminator():
    raw = iccp.encode_rg_connect(message(sender_name="pe-a"))

    assert raw[16:20] == b"\x00\x01\x00\x04"
    assert raw[20:] == b"pe-a"


def test_parameters_appear_in_the_required_order():
    raw = iccp.encode_rg_connect(message())

    assert raw.index(b"\x00\x05\x00\x04") < raw.index(b"\x00\x01\x00\x04")


def test_sender_name_length_counts_octets_not_characters():
    name = "ñ" * 40  # 80 octets in UTF-8, 40 characters
    raw = iccp.encode_rg_connect(message(sender_name=name))

    assert struct.unpack(">H", raw[18:20])[0] == 80
    assert iccp.decode_rg_connect(raw).sender_name == name


def test_round_trip_keeps_every_field():
    original = message(rg_id=4294967295, sender_name="pe-edge-01", message_id=0)

    assert iccp.decode_rg_connect(iccp.encode_rg_connect(original)) == original


@pytest.mark.parametrize(
    "overrides",
    [
        {"rg_id": -1},
        {"rg_id": 0x100000000},
        {"message_id": -1},
        {"message_id": 0x100000000},
        {"sender_name": ""},
        {"sender_name": "x" * 81},
        {"sender_name": "ñ" * 41},  # 82 octets
    ],
)
def test_encoder_rejects_fields_it_cannot_carry(overrides):
    with pytest.raises(ValueError):
        iccp.encode_rg_connect(message(**overrides))


def test_decoder_rejects_a_wrong_message_type():
    raw = bytearray(iccp.encode_rg_connect(message()))
    raw[1] = 0x01

    with pytest.raises(ValueError):
        iccp.decode_rg_connect(bytes(raw))


def test_decoder_rejects_a_length_field_that_does_not_match():
    raw = iccp.encode_rg_connect(message()) + b"\x00"

    with pytest.raises(ValueError):
        iccp.decode_rg_connect(raw)


def test_decoder_rejects_parameters_out_of_order():
    body = iccp.encode_parameter(iccp.PARAM_SENDER_NAME, b"pe-a") + iccp.encode_parameter(iccp.PARAM_RG_ID, struct.pack(">I", 7))
    raw = struct.pack(">HH", iccp.MSG_TYPE_RG_CONNECT, 4 + len(body)) + struct.pack(">I", 1) + body

    with pytest.raises(ValueError):
        iccp.decode_rg_connect(raw)


def test_decoder_rejects_a_truncated_parameter():
    raw = iccp.encode_rg_connect(message())
    cut = raw[:-2]
    fixed = struct.pack(">HH", iccp.MSG_TYPE_RG_CONNECT, len(cut) - 4) + cut[4:]

    with pytest.raises(ValueError):
        iccp.decode_rg_connect(fixed)
