# DHCP Snooping Binding Abuse

**Family**: DHCPv4 & DHCPv6 · **Priority**: P3

## What it abuses

DHCP snooping builds a binding table that maps each client's MAC address, IP address, VLAN and port. Other protections, such as ARP inspection and IP source guard, depend on that table. Manipulating the table, through forged DHCP messages, weakens every control that uses it.

## Protocols involved

- DHCP snooping (vendor feature)
- Dynamic ARP Inspection
- IP Source Guard

## Goal

Create false bindings, so that the protections that depend on them accept the attacker's traffic.

## How it works

The attacker sends DHCP messages that create or change bindings for addresses it does not hold. The table then allows traffic from those addresses on the attacker's port, and ARP inspection accepts the matching packets. The attacker gains the identity of another client through the protections that should prevent it.

## What an auditor checks

- Test whether forged bindings are created from an untrusted port.
- Check that bindings expire and are checked against the port.
- Check which controls depend on the binding table.

## Defenses

- Snooping on all access ports, with only server ports trusted.
- Rate limits and maximum bindings per port.
- Monitoring of binding changes.

## Implementation

- Module: `src/macabre/attacks/dhcp_snooping_binding_abuse.py`, panel `DHCP Snooping Binding Abuse`.
- Two client messages from the port under test, with the client MAC and address the operator gives: `request` (DHCPREQUEST, option 50 requests the address) and `release` (DHCPRELEASE, ciaddr is the address). The Ethernet source is this port's own MAC, so a switch with MAC verification has a mismatch to act on.
- The module sends and counts the messages. It does not read the binding table and does not decide whether an accepted message is a finding.
- Unit tests: `tests/test_dhcp_snooping_binding_abuse.py` (12 tests).

## Lab validation

`scripts/lab/dhcp_snooping_binding_abuse_lab.sh` sends one DHCPREQUEST and one DHCPRELEASE for client 02:00:00:00:00:80 and 10.96.0.50 over a direct veth link to a receiver, and checks that both arrive with the chosen fields. Exit 1 is the only outcome on this topology: it proves delivery, not a binding change. The lab has not been run yet.

Not tested: whether any switch records, removes or rejects a binding. A Linux bridge does no DHCP snooping, and the direct link has no switch.

## Related

The other techniques in this family are listed in the [family index](README.md).
