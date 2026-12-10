# CFM / 802.1ag Spoofing

**Family**: Discovery & Management Protocols · **Priority**: P3

## What it abuses

Connectivity Fault Management (CFM, IEEE 802.1ag) detects faults in a bridged network with maintenance points that send continuity messages. A forged continuity message from a maintenance point with another identifier can hide a fault or create a false alarm.

## Protocols involved

- IEEE 802.1ag (CFM)
- ITU-T Y.1731 (OAM functions for Ethernet)

## Goal

Hide a fault, or raise a false alarm, by impersonating a maintenance point.

## How it works

The attacker sends continuity check messages that carry a maintenance point identifier the network expects. The monitoring points record the link as healthy, even if it is not, or they record a fault when none exists. The audit checks whether faults are believed on the basis of identifiers alone.

## What an auditor checks

- List the maintenance points and their identifiers.
- Test whether a foreign identifier is accepted.
- Check whether the monitoring system compares identifiers.

## Defenses

- Maintenance point identifiers reviewed against an inventory.
- Monitoring of CFM alarms.
- Access control on the segments where CFM runs.

## Implementation

- Module: `src/macabre/attacks/cfm_802_1ag_spoofing.py`. Sends Continuity Check Messages (802.1ag, opcode 1): Ethernet II to 01:80:c2:00:00:3X (X = MD level), EtherType 0x8902, MD level and version 0 in the first octet, RDI and period in the flags, first TLV offset 70, sequence 0, 13-bit MEP ID, 48-octet MEG ID, 16 reserved octets, and an end TLV. The CCM is 75 octets; the first TLV starts at octet 74. Between 1 and 20 CCMs.
- The layout of the 48-octet MEG ID (format octet 2, length octet, name, zero padding) and the reserved octets follow the module's reading of 802.1ag. The format value 2 was not checked against the standard text.
- Only CCMs are sent. Loopback, link trace and other CFM messages are not implemented.
- Unit tests: `tests/test_cfm_802_1ag_spoofing.py` (22 tests).
- Lab script: `scripts/lab/cfm_802_1ag_spoofing_lab.sh`. A direct veth link; the receiver decodes the frames with its own parser. Not run yet.

## Lab validation

Not validated. The lab proves that the CCMs leave the attacker in the 802.1ag layout and decode with the chosen MEP ID, MEG ID and MD level. No MEP takes part, so whether a MEP reports a mismerge, an unexpected MEP or a remote defect is not tested. No MEP or switch has been tested.

## Related

The other techniques in this family are listed in the [family index](README.md).
