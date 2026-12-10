# G.8032 ERPS Control Spoofing

**Family**: Link Aggregation & Redundancy · **Priority**: P3

## What it abuses

G.8032 (Ethernet Ring Protection Switching) protects a ring topology. Ring nodes exchange R-APS messages to block a link and to switch traffic when a failure occurs. R-APS messages are not authenticated, so a forged message can trigger a protection switch or block a healthy link.

## Protocols involved

- ITU-T G.8032 (ERPS)
- R-APS messages

## Goal

Trigger a protection switch, or block a healthy link, in the ring.

## How it works

The attacker sends R-APS messages that signal a failure or a block. The ring nodes change the blocked link and move traffic, which can cut the ring or create a loop if the messages are repeated. The audit checks whether the ring accepts messages from ports that are not part of it.

## What an auditor checks

- List the ring ports and check that no access port can reach them.
- Test whether an R-APS message from outside is accepted.
- Check the protection state after a forged signal.

## Defenses

- Ring membership limited to trusted ports.
- Monitoring of protection state changes.
- Physical separation of the ring from user ports.

## Implementation

- Module: `src/macabre/attacks/g8032_erps_control_spoofing.py`. Sends R-APS messages to `01:19:A7:00:00:<ring ID>` (ring ID 1 to 239), EtherType 0x8902, as an ETH OAM PDU with OpCode 40, flags 0, first TLV offset 32, 32 octets of R-APS specific information and an end TLV. The request is SF (1011) or NR (0000), with an optional RB flag on NR. The operator sets the node ID and the MEL.
- Panel: `src/macabre/gui/g8032_erps_control_spoofing_panel.py`, registered in the main window.
- Unit tests: `tests/test_g8032_erps_control_spoofing.py`.
- Lab script: `scripts/lab/g8032_erps_control_spoofing_lab.sh`. Two namespaces on a veth pair; the receiver decodes the frames with its own parser.
- Not verified against the standard text: the bit positions of the request and the RB flag inside octet 1 of the R-APS specific information, and the node ID placement at octets 2 to 7. The module marks them. The ring ID destination, OpCode 40, the 32-octet information field and the SF and NR codes are from the sources cited in the module docstring.
- Not implemented: the ring protection state machine. The module does not join a ring and does not check whether any node accepts the message.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. Its receiver decoder was cross-checked against module frames for SF and NR with RB. The lab proves the frame layout on the wire, if run on a Linux host. It does not test any ring node, so it cannot show that a node unblocks a port or moves the block.

## Related

The other techniques in this family are listed in the [family index](README.md).
