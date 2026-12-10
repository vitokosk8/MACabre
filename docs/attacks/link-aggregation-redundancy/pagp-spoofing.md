# PAgP Spoofing

**Family**: Link Aggregation & Redundancy · **Priority**: P3

## What it abuses

Port Aggregation Protocol (PAgP) is the Cisco negotiation protocol for EtherChannel, equivalent in purpose to LACP. PAgP messages are not authenticated, so a device can send them and take part in the bundle negotiation.

## Protocols involved

- Port Aggregation Protocol (PAgP, Cisco)

## Goal

Form a channel with the attacker's port, so that traffic hashed onto it is delivered there.

## How it works

The attacker sends PAgP messages that advertise a partner. The switch forms a channel with the attacker's port, and traffic hashed onto that channel can reach the attacker. The effect matches LACP spoofing, with the Cisco protocol.

## What an auditor checks

- Test whether PAgP from an access port forms a channel.
- Check the PAgP mode of each port.
- Check whether a channel change is logged.

## Defenses

- PAgP only on ports configured for it, or disabled on access ports.
- Monitoring of channel membership.
- Port security on channel members.

## Implementation

- Module: `src/macabre/attacks/pagp_spoofing.py`. Sends PAgP info PDUs: 802.3 to 01:00:0c:cc:cc:cc, LLC AA AA 03, SNAP OUI 00:00:0c with protocol 0x0104, then a 46-octet info PDU with no TLVs. The presented device ID, port ifindex and group ifindex are the operator's; the partner fields hold the partner device and ifindex the operator enters (zero by default). Between 1 and 20 PDUs.
- Field offsets follow the Wireshark PAgP dissector: local device at 2, local sent port ifindex at 10, local group capability at 14, local group ifindex at 18, partner device at 22, partner count at 42, number of TLVs at 44, first TLV at 46.
- Module choices not given by the source and not verified against a device: version octet 1, learn capability 1, local port priority 128, partner learn capability and priority 0, default flags 0x06 (auto mode and consistent state).
- Flush PDUs and TLVs are not implemented.
- Unit tests: `tests/test_pagp_spoofing.py` (21 tests).
- Lab script: `scripts/lab/pagp_spoofing_lab.sh`. A direct veth link; the receiver decodes the frames with its own parser. Not run yet.

## Lab validation

Not validated. The lab proves that the info PDUs leave the attacker in the layout the dissector reads and decode with the presented device, port and group. No switch takes part, so whether a switch adds the port to a channel, or flaps it, is not tested. The module-chosen values may be rejected by a real switch. No switch has been tested.

## Related

The other techniques in this family are listed in the [family index](README.md).
