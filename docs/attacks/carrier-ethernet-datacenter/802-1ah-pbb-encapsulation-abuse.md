# 802.1ah PBB Encapsulation Abuse

**Family**: Carrier Ethernet & Data Center · **Priority**: P3

## What it abuses

Provider Backbone Bridging (IEEE 802.1ah) encapsulates customer frames in a backbone frame with new source and destination MAC addresses. The backbone switches learn only backbone addresses, and the service identifier (I-SID) decides which service the frame belongs to.

## Protocols involved

- IEEE 802.1ah (PBB, MAC-in-MAC)
- IEEE 802.1ad

## Goal

Deliver customer traffic in another customer's service, by controlling the backbone fields.

## How it works

The attacker sends customer frames that the edge encapsulates with the wrong service identifier, or that try to carry a backbone address of another customer. If the edge does not set those fields, the frame is delivered in another customer's service.

## What an auditor checks

- Check the I-SID mapping on each edge port.
- Test whether a customer can choose its I-SID.
- Verify that backbone addresses are set by the edge only.

## Defenses

- I-SID set by the edge from the port configuration.
- Separate backbone address spaces per service.
- Monitoring of I-SID mappings.

## Implementation

- Module: `src/macabre/attacks/pbb_encapsulation_abuse.py`. Sends frames with a B-TAG (EtherType 0x88A8, backbone VID chosen by the operator), an I-TAG (EtherType 0x88E7, I-PCP, I-DEI and UCA chosen by the operator, and a 24-bit I-SID chosen by the operator), and a customer destination, source and payload. No key is used; PBB has no integrity value.
- Panel: `src/macabre/gui/pbb_encapsulation_abuse_panel.py`, registered in the main window.
- Unit tests: `tests/test_pbb_encapsulation_abuse.py` (12 tests).
- Lab script: `scripts/lab/pbb_encapsulation_abuse_lab.sh`. Two namespaces on a veth pair; the receiver decodes the B-VID and the I-SID with its own parser.
- The module does not check whether a PBB edge maps the I-SID or accepts it from this port. The observer on the far side must check which service the frame reaches.
- Verified from sources: the B-TAG EtherType 0x88A8 with PCP, DEI and a 12-bit VID; the I-TAG EtherType 0x88E7 with PCP, DEI, a customer address indicator and a 24-bit I-SID; the frame order B-DA, B-SA, B-TAG, I-TAG, C-DA, C-SA. Not verified against the standard text: the bit positions of the I-TAG flags byte. One source lists MIM EtherType 0x887E in a field list; the module uses 0x88E7.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. The receiver's decoder was cross-checked against a module frame (B-VID 100, I-SID 4242, 51 octets). The lab proves the frame layout on the wire, if run on a Linux host. It involves no PBB edge, so it cannot show whether an edge maps the I-SID or accepts it from this port.

## Related

The other techniques in this family are listed in the [family index](README.md).
