# 802.1AS gPTP Manipulation

**Family**: Industrial & Specialized L2 · **Priority**: P3

## What it abuses

Generalized PTP (gPTP, IEEE 802.1AS) is the profile used for time-sensitive networks. Its peer-to-peer delay measurements compensate the delay of each link. A forged peer-delay response can change the measured delay and so the time error that the network accumulates.

## Protocols involved

- IEEE 802.1AS (gPTP, peer-to-peer delay mechanism)
- IEEE 802.1AS-2020

## Goal

Introduce a time error along the network, by faking path delay measurements.

## How it works

The attacker sends peer-delay responses that report a longer or shorter delay than the real one. The clocks compensate by the wrong amount, and the time error grows along the chain. The audit measures the error the attack introduces.

## What an auditor checks

- Check which ports exchange peer-delay messages.
- Test whether a forged response from an access port is accepted.
- Measure the time error with and without the forged responses.

## Defenses

- Peer-delay exchange restricted to the network's own links.
- Monitoring of path delay and time error.
- Physical separation of the time network.

## Implementation

- Module: `src/macabre/attacks/gptp_802_1as_audit.py`. A passive audit: it captures gPTP frames (EtherType 0x88F7) on the port under audit, parses the common header and the Follow_Up rate offset, and reports four findings: competing Sync sources in a domain, Follow_Up messages with no matching Sync in a recent window, peer-delay responses from source ports not on a known list, and rate offsets beyond a configured limit. It never builds, sends or changes a gPTP frame.
- Panel: `src/macabre/gui/gptp_802_1as_audit_panel.py`, registered in the main window. Sends nothing.
- Unit tests: `tests/test_gptp_802_1as_audit.py` (20 tests).
- Lab script: `scripts/lab/gptp_802_1as_audit_lab.sh`. Reference traffic from one sender namespace, the audit run on the other. Expects exactly one unexpected_pdelay_responder finding for a source that is not on the known list.
- Verified from sources: the PTP common header (34 octets), the Sync (0) and Follow_Up (8) message types, the EtherType 0x88F7, the peer-delay destination 01-80-C2-00-00-0E, the Follow_Up organization TLV with organization 00-80-C2 and subtype 1, and the 2^41 scale of the cumulative scaled rate offset.
- Not verified in the sources used: the Pdelay_Req (2), Pdelay_Resp (3) and Pdelay_Resp_Follow_Up (0xA) message numbers, the TLV type 0x0003, the 10-octet sourcePortIdentity, the rate offset field position inside the TLV, and the conversion of the rate offset to parts per million. The module marks each of them.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. The detector's logic was run on the lab's reference frames in memory: seven frames (three Sync, three Follow_Up with zero rate, one Pdelay_Resp from an unlisted source), with one unexpected_pdelay_responder finding for that source and no other finding. This shows the audit classifies controlled traffic as designed. It does not show that a real device sends these messages, or that the unverified values match a real gPTP stack.

## Related

The other techniques in this family are listed in the [family index](README.md).
