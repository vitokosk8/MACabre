"""ICCP RG Connect encoding for MC-LAG / vPC control messages (RFC 7275), part 1 of 2.

ICCP (Inter-Chassis Communication Protocol) synchronises two PEs in a redundancy group. Its messages
are carried inside LDP messages, and RFC 7275 gives the RG Connect message as the first message a PE
sends to join a group. This module builds that ICC message and parses it back. It does not carry the
message over the wire: the LDP session (Hello, Initialization, Keepalive) and the ICCP capability
advertisement are part 2 and are not implemented here. Without them no peer accepts the message.

Layout used (RFC 7275 section 6):
  ICC header:   U-bit and message type (15 bits, RG Connect = 0x0700), message length (2 octets,
                counted from the Message ID onwards), Message ID (4 octets).
  ICC RG ID TLV: type 0x0005, length 4, the redundancy group ID (4 octets).
  ICC Sender Name TLV: type 0x0001, length in octets, UTF-8 name of at most 80 octets, no terminator.
Each parameter is: U-bit, F-bit, type (14 bits), length (2 octets), value.

Intended only for networks you own or are explicitly authorized to test.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

MSG_TYPE_RG_CONNECT = 0x0700
PARAM_RG_ID = 0x0005
PARAM_SENDER_NAME = 0x0001
MAX_SENDER_NAME = 80
MAX_U32 = 0xFFFFFFFF


@dataclass(frozen=True)
class RgConnect:
    rg_id: int          # redundancy group ID, 32-bit
    sender_name: str    # ICC sender name, UTF-8, at most 80 octets
    message_id: int     # 32-bit message identifier


def validate_rg_connect(message: RgConnect) -> None:
    """Raise ValueError if any field is outside what the encoding can carry."""
    if not 0 <= message.rg_id <= MAX_U32:
        raise ValueError("The RG ID must be a 32-bit value.")
    if not 0 <= message.message_id <= MAX_U32:
        raise ValueError("The message ID must be a 32-bit value.")
    encoded = message.sender_name.encode("utf-8")
    if not encoded:
        raise ValueError("The sender name is required.")
    if len(encoded) > MAX_SENDER_NAME:
        raise ValueError(f"The sender name must be at most {MAX_SENDER_NAME} octets in UTF-8.")


def encode_parameter(param_type: int, value: bytes) -> bytes:
    """Parameter with U-bit and F-bit clear: type (14 bits), length (2 octets), value."""
    if not 0 <= param_type <= 0x3FFF:
        raise ValueError("Parameter type must fit in 14 bits.")
    return struct.pack(">HH", param_type, len(value)) + value


def encode_rg_connect(message: RgConnect) -> bytes:
    """ICC RG Connect message: header, Message ID, RG ID TLV, Sender Name TLV."""
    validate_rg_connect(message)
    body = (
        struct.pack(">I", message.message_id)
        + encode_parameter(PARAM_RG_ID, struct.pack(">I", message.rg_id))
        + encode_parameter(PARAM_SENDER_NAME, message.sender_name.encode("utf-8"))
    )
    header = struct.pack(">HH", MSG_TYPE_RG_CONNECT, len(body))  # U-bit clear, type 0x0700
    return header + body


def decode_rg_connect(raw: bytes) -> RgConnect:
    """Parse an RG Connect message built by `encode_rg_connect`. Raise ValueError on any mismatch."""
    if len(raw) < 4:
        raise ValueError("Message shorter than the ICC header.")
    msg_type, length = struct.unpack_from(">HH", raw, 0)
    if msg_type != MSG_TYPE_RG_CONNECT:
        raise ValueError(f"Not an RG Connect message: type 0x{msg_type:04x}.")
    if len(raw) != 4 + length:
        raise ValueError("Message length field does not match the bytes present.")
    message_id = struct.unpack_from(">I", raw, 4)[0]
    offset = 8
    params: dict[int, bytes] = {}
    order: list[int] = []
    while offset < len(raw):
        if offset + 4 > len(raw):
            raise ValueError("Truncated parameter header.")
        param_type, param_len = struct.unpack_from(">HH", raw, offset)
        if param_type & 0xC000:
            raise ValueError("U-bit or F-bit set on a parameter the module does not expect.")
        end = offset + 4 + param_len
        if end > len(raw):
            raise ValueError("Parameter runs past the end of the message.")
        params[param_type] = raw[offset + 4 : end]
        order.append(param_type)
        offset = end
    if order != [PARAM_RG_ID, PARAM_SENDER_NAME]:
        raise ValueError("Parameters are missing or out of the required order.")
    if len(params[PARAM_RG_ID]) != 4:
        raise ValueError("RG ID TLV must carry 4 octets.")
    return RgConnect(
        rg_id=struct.unpack(">I", params[PARAM_RG_ID])[0],
        sender_name=params[PARAM_SENDER_NAME].decode("utf-8"),
        message_id=message_id,
    )
