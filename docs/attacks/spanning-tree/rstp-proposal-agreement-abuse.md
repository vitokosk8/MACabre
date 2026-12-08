# RSTP Proposal/Agreement Abuse

**Family**: Spanning Tree (STP / RSTP / MSTP / PVST+) · **Priority**: P3

## What it abuses

RSTP speeds up convergence with a proposal and agreement handshake, which lets a port move to forwarding without waiting for timers. Forged proposals or agreements can make a port forward before the tree is ready.

## Protocols involved

- IEEE 802.1w (RSTP proposal and agreement)

## Goal

Force a port to forward before the topology is agreed, to create a path or a temporary loop.

## How it works

The attacker sends proposal BPDUs with the flags that trigger a rapid transition. A port that accepts them moves to forwarding before the tree has agreed on the topology, which can create a temporary loop or an unexpected path.

## What an auditor checks

- Test whether proposals from an access port trigger a transition.
- Measure the time between proposal and forwarding.
- Check whether the switch logs unexpected agreements.

## Defenses

- Edge ports configured as edge, with BPDU Guard.
- Monitoring of rapid transitions.
- Consistent RSTP configuration across all switches.

## Implementation

- Module: `src/macabre/attacks/rstp_proposal_agreement_abuse.py`, panel `RSTP Proposal/Agreement Abuse`.
- RST BPDUs (IEEE 802.1w, version 2, type 0x02) to the STP group address, from the port under test. Mode `proposal` sets the proposal flag; mode `agreement` sets the agreement and forwarding flags. Priorities and interval are set by the operator; the interval is at least 0.5 s.
- The module sends BPDUs and counts them. It does not measure how fast the switch moves the port, and does not decide whether a transition is a finding.
- Unit tests: `tests/test_rstp_proposal_agreement_abuse.py` (14 tests, including the 36-byte RST layout and the flag bits).

## Lab validation

`scripts/lab/rstp_proposal_agreement_abuse_lab.sh` sends one proposal and one agreement over a direct veth link to a receiver and checks that both arrive with their flags. A bridge is not used, because the Linux bridge does not forward the STP group address by default. Exit 1 is the only outcome on this topology: it proves delivery, not a port transition. The lab has not been run yet.

Not tested: any switch's proposal and agreement handling. The Linux kernel runs 802.1D Spanning Tree and does not implement the RSTP handshake.

## Related

The other techniques in this family are listed in the [family index](README.md).
