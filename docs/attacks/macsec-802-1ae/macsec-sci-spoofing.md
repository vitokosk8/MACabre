# MACsec SCI Spoofing

**Family**: MACsec / IEEE 802.1AE · **Priority**: P3

## What it abuses

Each MACsec secure channel is identified by a Secure Channel Identifier (SCI), made of a MAC address and a port number. The receiver uses the SCI in each frame to find the secure association. An attacker that uses another SCI causes the receiver to look up the wrong association.

## Protocols involved

- IEEE 802.1AE (SCI in the SecTAG)

## Goal

Make the receiver use the wrong secure association, or accept frames from another channel.

## How it works

The attacker sends frames with an SCI that belongs to another peer. The receiver either drops them, which is correct, or uses the other peer's association and fails their integrity check. The audit checks that SCI lookups are strict and that unknown SCIs are logged.

## What an auditor checks

- Test frames with an SCI that matches no association.
- Check whether a known SCI from another port is accepted.
- Check the logs for SCI mismatches.

## Defenses

- Strict SCI matching on the receiver.
- Monitoring of unknown SCIs.
- Unique CAKs per link.

## Implementation

- Module: `src/macabre/attacks/macsec_sci_spoofing.py`. Sends Ethernet II frames with EtherType 0x88E5 and a 14-octet SecTAG: TCI and AN, short length 0, packet number (must not be zero), SCI (MAC address and 2-octet port identifier), a placeholder payload and a 16-octet placeholder ICV. The SC bit is always set. The operator sets the SCI, the ES bit, the association number, the first packet number and the E and C bits.
- Panel: `src/macabre/gui/macsec_sci_spoofing_panel.py`, registered in the main window.
- Unit tests: `tests/test_macsec_sci_spoofing.py` (11 tests).
- Lab script: `scripts/lab/macsec_sci_spoofing_lab.sh`. Two namespaces on a veth pair; the receiver decodes the SecTAG with its own parser.
- No key is used. The payload and ICV are placeholders, so a receiver that knows the SCI would fail the integrity check. The probe is meant to show how a receiver handles an unknown SCI, through its counters and logs.
- Verified from sources: EtherType 0x88E5, the SecTAG field order, the TCI bits and the 16-octet default ICV. Not verified against the standard text: the split of the SCI into a 6-octet MAC and a 2-octet port identifier, and how a real receiver handles an unknown SCI.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. Its receiver decoder was cross-checked against module frames for two combinations of ES and encryption bits. The lab proves the frame layout on the wire, if run on a Linux host. It does not involve a MACsec receiver, so it cannot show how an unknown SCI is handled.

## Related

The other techniques in this family are listed in the [family index](README.md).
