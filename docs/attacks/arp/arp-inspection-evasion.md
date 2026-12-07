# ARP Inspection Evasion

**Family**: ARP · **Priority**: P3

## What it abuses

Dynamic ARP Inspection checks ARP packets against the DHCP snooping binding table or static bindings. Its rules have edges: for example, which packets it checks, which ports are trusted, and how it treats addresses that are not bound. Those edges are what an audit tests.

## Protocols involved

- ARP (RFC 826)
- Dynamic ARP Inspection
- DHCP snooping binding table

## Goal

Send ARP traffic that the inspection does not catch, so that a binding can be forged anyway.

## How it works

The audit sends ARP packets that differ from the usual form, from ports that are trusted or unbound, or with addresses that are not in the binding table. It records which packets pass and which are dropped, to show gaps in the policy rather than to attack the device.

## What an auditor checks

- Map which ports are trusted and why.
- Test packets with addresses outside the binding table.
- Check that inspection covers both requests and replies.

## Defenses

- Inspection enabled on all access ports and VLANs that need it.
- Trusted ports only on uplinks to known devices.
- Static bindings for hosts that do not use DHCP.

## Implementation

- Module: `src/macabre/attacks/arp_inspection_evasion.py`, panel `ARP Inspection Evasion`.
- Five variants, one frame each by default: `request` (consistent control), `reply` (consistent unsolicited reply), `mac-mismatch` (Ethernet source differs from the ARP sender MAC), `unbound-ip` (sender IP outside the binding table), `tagged` (ARP inside an 802.1Q tag for the chosen VLAN).
- The module sends the variants and counts them. It does not decide whether a switch accepted a variant. The sender MAC and IP are the operator's own port's bound values; the module does not spoof them.
- Unit tests: `tests/test_arp_inspection_evasion.py` (21 tests, wire-level checks of each variant).

## Lab validation

`scripts/lab/arp_inspection_evasion_lab.sh` puts the attacker and a receiver on one plain Linux bridge and checks that all five variants reach the receiver in the expected form. Exit 1 is the only outcome on this topology: it proves delivery, not evasion. The lab has not been run yet.

Not tested: any switch's Dynamic ARP Inspection. A Linux bridge does no ARP inspection, so the evasion question needs a DAI-capable switch with DHCP snooping bindings and the attacker on an untrusted port.

## Related

The other techniques in this family are listed in the [family index](README.md).
