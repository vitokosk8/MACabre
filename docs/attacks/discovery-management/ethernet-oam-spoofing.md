# Ethernet OAM Spoofing

**Family**: Discovery & Management Protocols · **Priority**: P3

## What it abuses

Ethernet OAM (IEEE 802.3ah) gives the two ends of a link a way to exchange status, events and loopback commands. A forged OAM frame can put the far end in loopback mode, or report link events that cause a shutdown.

## Protocols involved

- IEEE 802.3ah (Ethernet OAM)
- IEEE 802.3 slow protocols

## Goal

Put the far end of a link into loopback, or fake events that shut the link.

## How it works

The attacker sends OAM frames that request a remote loopback. The far end enters loopback mode and returns frames to the sender, which breaks forwarding on that link. Forged events can also trigger the peer to disable the port.

## What an auditor checks

- Test whether a loopback request is accepted from the peer.
- Check whether OAM is enabled on links that do not need it.
- Check whether loopback is logged.

## Defenses

- Disable OAM loopback on links that do not use it.
- Restrict OAM to point-to-point links.
- Monitoring of OAM events.

## Implementation

- Module: `src/macabre/attacks/ethernet_oam_spoofing.py`. Sends Loopback Control OAMPDUs (IEEE 802.3ah, clause 57): Ethernet II to 01:80:c2:00:00:02, EtherType 0x8809, subtype 0x03, flags (2 octets), code 0x04, command 0x01 (enable) or 0x02 (disable), padded to the 46-octet minimum payload so the frame is 60 octets without FCS. Between 1 and 20 OAMPDUs.
- The default flags (0x0010, local stable) are a choice made for the module, not a value verified against a device. The operator can change them.
- Information, Event Notification, Variable Request/Response and Organization Specific OAMPDUs are not implemented.
- Unit tests: `tests/test_ethernet_oam_spoofing.py` (16 tests).
- Lab script: `scripts/lab/ethernet_oam_spoofing_lab.sh`. A direct veth link; the receiver decodes the frames with its own parser. Not run yet.

## Lab validation

Not validated. The lab proves that the Loopback Control frames leave the attacker in the IEEE 802.3ah layout and decode with the enable command and the chosen flags. No OAM peer takes part, so whether a peer enters remote loopback, and whether the peer's OAM mode honours the command, are not tested. No peer or switch has been tested.

## Related

The other techniques in this family are listed in the [family index](README.md).
