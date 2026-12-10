# UDLD Spoofing

**Family**: Discovery & Management Protocols · **Priority**: P3

## What it abuses

UDLD (Unidirectional Link Detection) finds links where traffic flows in one direction only. It exchanges echo messages between the ends, and a forged or replayed echo can make a broken link look healthy, or make a good link look broken.

## Protocols involved

- UDLD (Unidirectional Link Detection, Cisco, vendor protocol)

## Goal

Keep a broken link up, or bring a healthy one down, by faking UDLD messages.

## How it works

The attacker sends UDLD messages that carry the expected identity of the peer. If the switch accepts them, a broken link stays up and traffic is black-holed, or a healthy link is shut down when the echoes are dropped. The effect depends on the mode configured.

## What an auditor checks

- Test whether a UDLD message from an untrusted source is accepted.
- Check whether UDLD is in normal or aggressive mode.
- Check what the switch does after a unidirectional alarm.

## Defenses

- UDLD in aggressive mode on fiber links where it is supported.
- Monitoring of UDLD alarms.
- Physical link checks.

## Implementation

- Module: `src/macabre/attacks/udld_spoofing.py`. Sends UDLD Flush messages (RFC 5171, opcode 3, version 1) to 01:00:0c:cc:cc:cc, in LLC and SNAP (OUI 00:00:0c, protocol 0x0111). The TLVs are Device-ID, Port-ID and Message Interval; the checksum is the RFC 5171 one's complement. Between 1 and 20 messages. Probe and Echo messages are not implemented: RFC 5171 does not specify how the ID pairs inside the Echo TLV are encoded.
- Odd-length PDUs: the RFC says the last byte is the low 8 bits of an extra word. The Flush PDU is 41 bytes, so this rule applies. It follows the RFC text and has not been checked against a Cisco device.
- Unit tests: `tests/test_udld_spoofing.py` (21 tests).
- Lab script: `scripts/lab/udld_spoofing_lab.sh`. A direct veth link; the receiver decodes the frames with its own parser. Not run yet.

## Lab validation

Not validated. The lab proves that the Flush frames leave the attacker with the RFC 5171 layout and decode with the identity the operator chose. No switch takes part, so whether a switch shuts the port down, and whether it accepts the odd-length checksum, are not tested. No switch has been tested.

## Related

The other techniques in this family are listed in the [family index](README.md).
