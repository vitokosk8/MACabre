# VLAN Translation Abuse

**Family**: VLAN & IEEE 802.1Q · **Priority**: P3

## What it abuses

Some switches translate one VLAN ID into another at the edge of a network, for example between an access VLAN and a provider VLAN. A translation rule that maps two VLANs onto the same ID, or maps unexpected IDs, merges traffic that should be separate.

## Protocols involved

- IEEE 802.1Q
- Vendor VLAN translation (mapping) features

## Goal

Reach a VLAN that a translation rule maps onto a VLAN the attacker should not reach.

## How it works

A host sends frames in a VLAN that the translation maps to a VLAN it should not reach. Because translation is done silently, the traffic passes without any tag rewriting the host can see. The audit reviews the mapping and tests the edge cases.

## What an auditor checks

- Export the translation table and look for collisions.
- Test traffic from each source VLAN and record the target VLAN.
- Check that unused VLAN IDs are not mapped.

## Defenses

- Review translation tables as part of configuration audits.
- Map only VLAN IDs that are needed.
- Document translation rules next to the VLAN design.

## Implementation

- Module: `src/macabre/attacks/vlan_translation_abuse.py`, panel `VLAN Translation Abuse`.
- One ARP probe per source VLAN the operator lists, each carrying an 802.1Q tag with that VLAN. Frames per VLAN and interval are set by the operator.
- The module sends and counts the probes. It does not read the switch's translation table and does not decide whether a mapping is wrong; the audit compares the table with what it observes on the far side.
- Unit tests: `tests/test_vlan_translation_abuse.py` (13 tests).

## Lab validation

`scripts/lab/vlan_translation_abuse_lab.sh` sends one probe for VLAN 10 and one for VLAN 20 from an attacker on a plain Linux bridge and checks that each reaches the receiver with its VLAN unchanged. Exit 1 is the only outcome on this topology: it proves delivery, not translation. The lab has not been run yet.

Not tested: any switch's translation table. A plain bridge does no translation, and the lab kernel has no VLAN-filtering bridge to emulate it.

## Related

The other techniques in this family are listed in the [family index](README.md).
