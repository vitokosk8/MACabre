# MST Region Spoofing

**Family**: Spanning Tree (STP / RSTP / MSTP / PVST+) · **Priority**: P3

## What it abuses

MSTP groups VLANs into instances and divides the network into regions. Switches in the same region must agree on the region name, revision and VLAN-to-instance mapping. A device that advertises a different region, or the same region with different mappings, can split the tree or move VLANs onto other paths.

## Protocols involved

- IEEE 802.1s (MSTP)
- MST configuration digest

## Goal

Move VLANs onto other spanning-tree paths by faking a region or its mapping.

## How it works

The attacker sends BPDUs that carry a region identity and a mapping. If a switch trusts them, the region boundary moves, and some VLANs are placed in instances that forward on different paths. Traffic for those VLANs changes route, and the tree may be split.

## What an auditor checks

- Compare the region name, revision and mapping on every switch.
- Test whether a foreign region is detected and reported.
- Check which instance each VLAN uses.

## Defenses

- Identical region configuration on all switches.
- BPDU Guard on edge ports.
- Monitoring of region digest mismatches.

## Implementation

- Module: `src/macabre/attacks/mst_region_spoofing.py`, panel `MST Region Spoofing`.
- MST BPDUs (IEEE 802.1Q clause 13, version 3, type 0x02) to the STP group address, from the port under test. The region name (up to 32 bytes), revision level and 16-byte configuration digest are the values the operator gives. The body is 102 bytes with no MSTI records.
- The module does not compute the digest from a VLAN-to-instance mapping. The digest is an input, so the audit chooses which value to test.
- Unit tests: `tests/test_mst_region_spoofing.py` (18 tests, including the configuration identifier layout and the version 3 length field).

## Lab validation

`scripts/lab/mst_region_spoofing_lab.sh` sends two MST BPDUs for region LAB-REGION, revision 5, over a direct veth link to a receiver, and checks that the name, revision and digest arrive unchanged. A bridge is not used, because the Linux bridge does not forward the STP group address. Exit 1 is the only outcome on this topology: it proves delivery of the fields, not region acceptance. The lab has not been run yet.

Not tested: any switch's region check, the instance a VLAN is placed in, or the digest computed from a real mapping. The Linux kernel does not run MSTP.

## Related

The other techniques in this family are listed in the [family index](README.md).
