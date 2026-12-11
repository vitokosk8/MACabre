# TRILL / SPB Control Abuse

**Family**: Carrier Ethernet & Data Center · **Priority**: P3

## What it abuses

TRILL (RFC 6325) and Shortest Path Bridging (IEEE 802.1aq) use link-state routing between bridges to compute forwarding paths. Their routing messages are not authenticated in all deployments, so a forged link-state message can change paths and install a false view of the topology.

## Protocols involved

- TRILL (RFC 6325, IS-IS based)
- IEEE 802.1aq (SPB)
- IS-IS

## Goal

Change the forwarding paths by injecting false link-state information.

## How it works

The attacker sends link-state messages that describe a link or bridge that does not exist, or that claim a shorter path through the attacker. The bridges recompute their forwarding, and traffic follows the path the attacker chose.

## What an auditor checks

- Check the authentication of link-state messages.
- Test whether a message from an access port is accepted.
- Check the link-state database for unknown bridges.

## Defenses

- Authenticated routing messages.
- Restriction of routing messages to core ports.
- Monitoring of link-state changes.

## Implementation

- Module: `src/macabre/attacks/trill_spb_control_abuse.py`. Sends TRILL-encapsulated data frames (EtherType 0x22F3): an outer Ethernet header to the next-hop RBridge, the 6-octet TRILL header with a chosen ingress and egress nickname and hop count, then an inner frame from a chosen end-station MAC. The module does not read replies and does not run IS-IS.
- Scope: the TRILL data plane only. SPB (IEEE 802.1aq) control messages are NOT implemented, so this page covers TRILL, not SPB.
- Panel: `src/macabre/gui/trill_spb_control_abuse_panel.py`, registered in the main window.
- Unit tests: `tests/test_trill_spb_control_abuse.py` (20 tests).
- Lab script: `scripts/lab/trill_spb_control_abuse_lab.sh`. Two namespaces on a veth pair; the receiver decodes the outer header, the TRILL header and the inner source MAC with its own parser, and checks three frames with ingress nickname 0x0002, egress 0x0003, hop count 20.
- Verified from sources: the TRILL header fields (version, reserved, M bit, options length, hop count in one 16-bit word) followed by the egress and ingress nicknames of 16 bits each; the nickname values 0x0000 (none), 0x0001 to 0xFFBF (dynamic) and 0xFFC0 (any RBridge); the multicast addresses 01-80-C2-00-00-40 (All-RBridges) and 01-80-C2-00-00-41 (All-IS-IS-RBridges); the outer header rebuilt at each hop.
- Not verified in the sources used: the TRILL EtherType 0x22F3, the bit positions inside the first header word (the module packs them in the order listed above), and whether a receiver accepts an ingress nickname that does not belong to its neighbour.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. The receiver's decoder was cross-checked against three module frames: ingress nickname 0x0002, egress 0x0003, hop count 20 and inner source 02:00:00:00:00:e1 were decoded. The lab proves the frame layout on the wire, if run on a Linux host. It involves no RBridge and no IS-IS, so it does not show whether an RBridge learns the inner source behind the forged nickname or forwards frames to the claimed RBridge. That needs a real TRILL campus you are authorized to test.

## Related

The other techniques in this family are listed in the [family index](README.md).
