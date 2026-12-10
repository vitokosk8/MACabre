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

## Implementation (part 1 of 2)

- Module: `src/macabre/attacks/mc_lag_iccp_rg_connect.py`. Builds and parses the ICCP RG Connect message of RFC 7275 section 6: header with type 0x0700 and length, Message ID, RG ID TLV (type 0x0005, length 4), Sender Name TLV (type 0x0001, UTF-8, at most 80 octets).
- Not implemented yet: the LDP session (Hello, Initialization, Keepalive) and the ICCP capability advertisement. Without them the message cannot be sent to a peer, so there is no panel and the status stays 📋.
- Unit tests: `tests/test_mc_lag_iccp_rg_connect.py` (18 tests).
- Lab script: `scripts/lab/mc_lag_iccp_rg_connect_lab.sh`. Local byte check only; no network. Not validated for any PE.

## Lab validation

Not validated for any PE. The lab proves that the encoder writes the RG Connect bytes that an independent decoder reads back. It does not prove that any peer accepts the message.

## Related

The other techniques in this family are listed in the [family index](README.md).
