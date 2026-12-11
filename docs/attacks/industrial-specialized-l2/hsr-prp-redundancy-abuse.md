# HSR / PRP Redundancy Abuse

**Family**: Industrial & Specialized L2 · **Priority**: P3

## What it abuses

High-availability Seamless Redundancy (HSR, IEC 62439-3) and Parallel Redundancy Protocol (PRP) send each frame over two paths and remove duplicates at the receiver, using a redundancy tag. Forged or altered redundancy tags can make receivers drop valid frames or accept duplicates.

## Protocols involved

- IEC 62439-3 (HSR and PRP)
- IEEE 802.3 frames with a redundancy tag

## Goal

Make receivers discard valid frames, or accept forged ones, by manipulating redundancy tags.

## How it works

The attacker sends frames with redundancy tags that match the sequence numbers of valid traffic. The receiver discards the real frame as a duplicate, or accepts the forged one as the first copy. The redundancy then hides the loss, so the effect can go unnoticed for some time.

## What an auditor checks

- Check the redundancy tags and the duplicate handling of each device.
- Test forged tags in a lab.
- Check whether duplicate discards are counted and reported.

## Defenses

- Redundancy devices that count and report discarded duplicates.
- Segregation of the two networks.
- Monitoring of redundancy statistics.

## Implementation

- Module: `src/macabre/attacks/hsr_prp_redundancy_abuse.py`. Sends forged HSR-tagged frames (EtherType 0x892F) or PRP-trailered frames, with the claimed node MAC, sequence number and path or LAN identifier chosen by the operator. Two sequence modes: repeat (one number reused) and advance (rising from a start value).
- Panel: `src/macabre/gui/hsr_prp_redundancy_abuse_panel.py`, registered in the main window.
- Unit tests: `tests/test_hsr_prp_redundancy_abuse.py` (24 tests).
- Lab script: `scripts/lab/hsr_prp_redundancy_abuse_lab.sh`. Two namespaces on a veth pair; the receiver decodes the HSR tag and the PRP trailer with its own parser. It checks three HSR frames and three PRP frames claiming one node MAC.
- Verified from sources: EtherType 0x892F; the HSR tag as 6 octets (path and LSDU size, 4 and 12 bits; sequence number, 16 bits; encapsulated EtherType); duplicate identification by source MAC and sequence number; the PRP RCT as 6 octets (sequence number, LAN identifier and LSDU size, 4 and 12 bits, and a suffix).
- Not verified in the standard text: the PRP suffix 0x88FB (taken from kernel source comments), the LAN identifier values for LAN A and LAN B (the module defaults to 0xA), the LSDU size definition (the module counts the bytes after the tag, and for PRP the padded payload), and the padding before the RCT. The module marks them.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. The receiver's decoder was cross-checked against module frames: three HSR frames (sequence 100 to 102) and three PRP frames (sequence 200 to 202) claiming one node MAC were decoded. The lab proves the frame layout on the wire, if run on a Linux host. It involves no HSR ring and no PRP LAN pair, so it does not show whether a receiver discards the claimed node's real frames as duplicates. That needs a real redundant network, on a lab network you are authorized to test.

## Related

The other techniques in this family are listed in the [family index](README.md).
