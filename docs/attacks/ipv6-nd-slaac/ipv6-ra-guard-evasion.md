# IPv6 RA Guard Evasion

**Family**: IPv6 Neighbor Discovery & SLAAC · **Priority**: P3

## What it abuses

RA Guard is a switch feature that drops RAs from untrusted ports. It must parse IPv6 extension headers and fragments to find the RA, and a packet that hides the RA in a form the filter does not parse can pass it.

## Protocols involved

- RA Guard (RFC 6105)
- IPv6 extension headers and fragmentation (RFC 8200)
- ICMPv6 Router Advertisement

## Goal

Send router advertisements that the switch filter does not parse, so that they reach the hosts.

## How it works

The attacker places the RA behind extension headers or in fragments, so the switch's filter does not see an RA at the expected position. A host that reassembles or parses the packet still processes the RA. The audit checks which forms the switch handles and which it lets through.

## What an auditor checks

- Test RA Guard with extension headers and fragments.
- Check the vendor's documented limits.
- Verify that unparsed packets are dropped, not forwarded.

## Defenses

- RA Guard with the latest parsing and drop-on-unknown behavior.
- Dropping of fragmented ICMPv6 on access ports where it is not needed.
- Monitoring of RA sources.

## Implementation

- Module: `src/macabre/attacks/ipv6_ra_guard_evasion.py`, panel `IPv6 RA Guard Evasion`.
- The same advertisement (SLAAC prefix, router lifetime, source link-layer address, hop limit 255) in three forms: `plain` (control), `ext-header` (Destination Options before ICMPv6) and `fragmented` (two IPv6 fragments, the ICMPv6 header in the first). The ICMPv6 checksum is computed over the whole advertisement before the fragmented form is cut.
- The module sends and counts the forms. It does not read the switch's filter and does not decide whether a passing form is a finding.
- Unit tests: `tests/test_ipv6_ra_guard_evasion.py` (16 tests, including a check that the reassembled fragments equal the plain form).

## Lab validation

`scripts/lab/ipv6_ra_guard_evasion_lab.sh` sends one advertisement in each form over a direct veth link to a receiver and checks that the plain RA, the RA behind Destination Options and the complete fragment pair all arrive. Exit 1 is the only outcome on this topology: it proves delivery, not a filter decision. The lab has not been run yet.

Not tested: any switch's RA Guard. A direct link has no switch, and a Linux bridge does no RA Guard.

## Related

The other techniques in this family are listed in the [family index](README.md).
