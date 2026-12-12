# EVPN Route Audit

**Family**: Carrier Ethernet & Data Center · **Priority**: P3

## What it abuses

BGP EVPN (RFC 7432) carries MAC/IP Advertisement routes (route type 2) that tell the other PEs which PE a MAC address sits behind. The MAC Mobility extended community carries a sequence number that rises when a MAC moves. A route that repeats a MAC from a second originator, or a sequence that goes down, can send traffic to the wrong PE. This row is the audit side of EVPN MAC/IP Advertisement Poisoning and EVPN MAC Mobility Abuse, which stay 📋 because their active versions are not implemented.

## Protocols involved

- BGP (TCP port 179) and its UPDATE message
- BGP EVPN, route type 2 (MAC/IP Advertisement) and the MAC Mobility extended community

## Goal

Detect, offline, a MAC advertised by two originators without a higher mobility sequence on the second, a sequence that goes down for one originator, and an originator you did not expect. The audit sends nothing.

## How it works

The audit reads a capture file (pcap) that already exists. It reassembles each TCP flow on port 179 in sequence order, stopping at the first gap, splits the stream into BGP messages by the marker and the length, and parses each UPDATE. For EVPN routes it reads the route type 2 fields and the MAC Mobility sequence, and keeps one record per route distinguisher and MAC. It never builds, injects or sends a BGP message or a route.

## What an auditor checks

- Whether one MAC is advertised by two PEs without a sequence that moves forward.
- Whether the mobility sequence of one PE goes down.
- Whether the advertising next hops match the list of PEs the network should have.

## Defenses

- Use BGP authentication and restrict the peers that may advertise EVPN routes.
- Keep the list of PEs under review and reject unexpected next hops.
- Monitor MAC mobility and sequence numbers.

## Implementation

- Module: `src/macabre/attacks/evpn_route_audit.py`. An offline audit of a pcap. It reports a duplicate MAC advertisement, a MAC Mobility sequence regression and an unexpected originator. It never builds, sends or injects a route.
- Panel: `src/macabre/gui/evpn_route_audit_panel.py`. It reads a file and sends nothing.
- Unit tests: `tests/test_evpn_route_audit.py` (20 tests).
- Lab script: `scripts/lab/evpn_route_audit_lab.sh`. It needs no root and no network. It writes a capture with a legitimate MAC move and expects three routes and no finding.
- Verified from sources: the BGP marker of 16 octets and the UPDATE type 2; the UPDATE layout; the MP_REACH_NLRI fields (AFI, SAFI, next-hop length, next hop, reserved octet, NLRI); the route type 2 field order (route distinguisher 8, Ethernet segment identifier 10, Ethernet tag 4, MAC length 1, MAC 6, IP length 1, IP, MPLS label); the MAC Mobility extended community type 0x06 and subtype 0x00; the sequence number as 4 octets.
- Not verified in the sources used: the path attribute codes (14 for MP_REACH_NLRI, 16 for extended communities), the EVPN AFI 25 and SAFI 70, the offset of the sequence number inside the community, and the sticky bit. The originator is taken as the MP_REACH next hop, which is an assumption about the deployment. TCP reassembly is simplified.

## Lab validation

Not validated. The lab was not run against a real network. Its capture is written with the same layout the audit reads, so the lab checks wiring and parsing only. A first run found two faults in the lab's own fixtures (a MAC of seven octets instead of six, and one shared TCP sequence space for two sessions), both fixed. The final run read three of three routes and raised no finding on the legitimate move. The in-memory tests cover the duplicate, regression and unexpected cases. No router or real BGP session was involved.

## Related

The other techniques in this family are listed in the [family index](README.md).
