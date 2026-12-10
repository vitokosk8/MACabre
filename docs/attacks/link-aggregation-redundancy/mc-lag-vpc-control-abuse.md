# MC-LAG / vPC Control Abuse

**Family**: Link Aggregation & Redundancy · **Priority**: P3

## What it abuses

Multi-chassis link aggregation (MC-LAG, vPC) lets two switches present one logical aggregate to a host. The switches coordinate through a peer link and a keepalive. Forged keepalive or peer messages can make both switches believe they are the only active peer.

## Protocols involved

- Vendor MC-LAG and vPC control plane
- IEEE 802.1AX

## Goal

Cause split brain, so that both switches act as the active peer.

## How it works

The attacker sends control messages that claim a failed peer or a different role. Both switches may become active at once, which is called split brain. Hosts then send traffic to both, and some of it is dropped or duplicated.

## What an auditor checks

- Check the keepalive path and whether it is separate from data traffic.
- Test whether a control message from an access port is accepted.
- Check the split-brain behavior in a lab.

## Defenses

- Dedicated keepalive links, not shared with data.
- Authentication of control messages where supported.
- Monitoring of peer state.

## Implementation (parts 1 and 2 of 2)

- Part 1, module `src/macabre/attacks/mc_lag_iccp_rg_connect.py`: builds and parses the ICCP RG Connect message of RFC 7275 section 6. Header with type 0x0700 and length, Message ID, RG ID TLV (type 0x0005, length 4), Sender Name TLV (type 0x0001, UTF-8, at most 80 octets). Unit tests: `tests/test_mc_lag_iccp_rg_connect.py` (18 tests). Lab script: `scripts/lab/mc_lag_iccp_rg_connect_lab.sh`, a local byte check with no network.
- Part 2, module `src/macabre/attacks/mc_lag_iccp_ldp.py`: LDP framing that carries ICCP. Builds and parses the LDP PDU (version 1, LSR ID, label space) and its messages: Hello (0x0100, UDP 646) with the Common Hello TLV and an optional IPv4 Transport Address TLV, Initialization (0x0200) with the Common Session Parameters TLV (0x0500) and the ICCP capability TLV (0x0700, RFC 7275 section 12.2), KeepAlive (0x0201), Capability (0x0202) with the S-bit set, and an RG Connect (0x0700) sent inside a PDU. Unit tests: `tests/test_mc_lag_iccp_ldp.py` (18 tests).
- Not implemented yet: the socket and session state machine (Hello exchange, TCP session, Initialization and KeepAlive procedures, sending RG Connect after the session is up). Without it no message reaches a peer, so there is no panel and the status stays 📋.
- Two layouts are not quoted from the RFC text and are marked in the module: the Common Session Parameters length (14 octets) and the S-bit value of the ICCP capability. The LDP port 646 and the Hello multicast address are not verified against RFC 5036 text.

## Lab validation

Not validated for any PE. The lab proves that the encoder writes the RG Connect bytes that an independent decoder reads back. It does not prove that any peer accepts the message.

## Related

The other techniques in this family are listed in the [family index](README.md).
