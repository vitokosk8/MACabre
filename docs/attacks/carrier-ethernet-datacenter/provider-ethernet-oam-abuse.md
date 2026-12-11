# Provider Ethernet OAM Abuse

**Family**: Carrier Ethernet & Data Center · **Priority**: P3

## What it abuses

Service-level OAM for provider Ethernet (ITU-T Y.1731) tests the connectivity of a service between customer endpoints. Loopback and linktrace messages are used to find faults, and a forged message from a provider endpoint can alter the test results or trigger a false fault.

## Protocols involved

- ITU-T Y.1731 (service OAM)
- IEEE 802.1ag (CFM)

## Goal

Alter the results of service tests, or trigger false faults in the provider's tools.

## How it works

The attacker sends loopback or linktrace messages that carry a provider endpoint identifier. If the provider network accepts them from a customer port, the test results can be changed, or the provider's fault tools report a false path. The audit checks that these messages stay inside the provider network.

## What an auditor checks

- Test whether service OAM from a customer port is accepted.
- Check the identifiers of provider endpoints.
- Verify that OAM is filtered at the customer edge.

## Defenses

- Filter OAM at the customer edge.
- Authenticated and identified endpoints.
- Monitoring of fault reports.

## Implementation

- Module: `src/macabre/attacks/provider_ethernet_oam_abuse.py`. Sends CFM loopback messages (LBM, opcode 3) to a target MAC, or linktrace messages (LTM, opcode 5) to the CFM multicast address for the chosen level, both in EtherType 0x8902 frames. The origin MAC, maintenance level, transaction identifier, TTL and target are chosen by the operator. The module does not read replies and does not know the provider's MEPs.
- Panel: `src/macabre/gui/provider_ethernet_oam_abuse_panel.py`, registered in the main window.
- Unit tests: `tests/test_provider_ethernet_oam_abuse.py` (21 tests).
- Lab script: `scripts/lab/provider_ethernet_oam_abuse_lab.sh`. Two namespaces on a veth pair; the receiver decodes the CFM header, transaction identifier and MAC addresses with its own parser, and checks three LBM frames at level 4 with transaction identifiers 1 to 3.
- Verified from sources: the CFM opcodes CCM 1, LBR 2, LBM 3, LTR 4 and LTM 5; the Y.1731 CFM header of MEL (3 bits), version (5 bits), opcode, flags and first TLV offset; the 4-octet loopback transaction identifier; the linktrace fields transaction identifier (4), TTL (1), origin MAC (6) and target MAC (6); the linktrace reply returned to the origin MAC.
- Not verified in the sources used: the first TLV offsets (the module writes 4 for LBM and 17 for LTM), the LTM flags (the module writes 0), the linktrace multicast address 01-80-C2-00-00-3x (it follows the existing CFM module), and the end TLV value 0.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. The receiver's decoder was cross-checked against three module frames: level 4, opcode 3, first TLV offset 4, transaction identifiers 1 to 3, origin 02:00:00:00:00:c0 and target 02:00:00:00:00:c1 were decoded. The lab proves the frame layout on the wire, if run on a Linux host. It involves no provider MEP and no linktrace path, so it does not show whether a provider answers a forged loopback from a customer port or relays a forged linktrace. That needs a provider service you are authorized to test.

## Related

The other techniques in this family are listed in the [family index](README.md).
