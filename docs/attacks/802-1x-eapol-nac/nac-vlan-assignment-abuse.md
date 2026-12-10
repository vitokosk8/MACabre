# NAC VLAN Assignment Abuse

**Family**: 802.1X / EAPOL / NAC · **Priority**: P3

## What it abuses

Authentication servers can assign a VLAN to a supplicant after it authenticates, using RADIUS attributes. A misconfigured or spoofed assignment places the client in a VLAN it should not reach, and the switch enforces the placement without further checks.

## Protocols involved

- RADIUS tunnel attributes for VLAN assignment (RFC 3580)
- IEEE 802.1X
- IEEE 802.1Q

## Goal

Obtain a VLAN assignment the attacker should not receive, through a group, an identity or a fallback.

## How it works

The attacker gets the authentication server to assign a VLAN through a group or identity it controls, or uses a fallback VLAN that is more permissive than intended. The client then sits in that VLAN and has the access the assignment gives.

## What an auditor checks

- List the VLAN assignments for each group.
- Check the fallback and guest VLANs.
- Test whether a client in the guest VLAN can reach protected VLANs.

## Defenses

- Explicit assignment rules with a deny default.
- Review fallback and guest VLAN access.
- Monitoring of VLAN assignments.

## Implementation

- Module: `src/macabre/attacks/nac_vlan_assignment_abuse.py`. One exchange per identity: EAPOL-Start, identity request, identity response carrying the tested identity, then the first answer that ends the exchange (EAP-Success, EAP-Failure, or a method request). The stop event is checked before each identity.
- The VLAN is not read by the module. It is set by the server through RADIUS and must be read on the switch port.
- Unit tests: `tests/test_nac_vlan_assignment_abuse.py` (17 tests).
- Lab script: `scripts/lab/nac_vlan_assignment_abuse_lab.sh`. Exchange check against a test authenticator with a fixed policy over a direct veth link. Not run yet.

## Lab validation

Not validated. The lab proves that one exchange per identity reaches a test authenticator and that the probe records EAP-Success for guest, EAP-Failure for contractor and a method request for staff. It does not observe any VLAN. The VLAN result needs a switch with 802.1X and a RADIUS server behind it, with the port's VLAN read before and after each identity. No switch or server has been tested.

## Related

The other techniques in this family are listed in the [family index](README.md).
