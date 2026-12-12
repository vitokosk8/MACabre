# PTP Grandmaster Change Audit

**Family**: Industrial & Specialized L2 · **Priority**: P3

## What it abuses

PTP (IEEE 1588) chooses the grandmaster clock of a domain with the Best Master Clock Algorithm, from the qualities advertised in Announce messages. A clock that advertises a better quality than the current grandmaster would take over the domain's time.

## Protocols involved

- IEEE 1588 (PTP): Announce messages and the BMCA

## Goal

Detect, passively, a clock that advertises a better quality than the current grandmaster, a quality tie broken by identity, or a grandmaster you did not expect. This is the audit side of PTP Grandmaster Impersonation. The active version, announcing a better clock, is not implemented.

## How it works

The audit captures Announce messages on the port under audit (EtherType 0x88F7) and tracks the grandmaster of record per domain. It compares each Announce with that record using the BMCA order: priority1, clockClass, clockAccuracy, offsetScaledLogVariance, priority2, then identity. It sends nothing.

## What an auditor checks

- Which clock identities announce in each domain.
- Whether a clock with a better quality appears, and when.
- Whether the grandmasters match the list the network should have.

## Defenses

- Restrict Announce to known ports, and use authentication where the profile allows it.
- Keep the grandmaster list under review.
- Monitor grandmaster changes.

## Implementation

- Module: `src/macabre/attacks/ptp_grandmaster_change_audit.py`. A passive audit of Announce messages. It reports a better quality claim, a quality tie with a different identity, and an identity not on the expected list. It never builds, sends or changes an Announce and never claims to be a grandmaster.
- Panel: `src/macabre/gui/ptp_grandmaster_change_audit_panel.py`. Sends nothing.
- Unit tests: `tests/test_ptp_grandmaster_change_audit.py` (16 tests).
- Lab script: `scripts/lab/ptp_grandmaster_change_audit_lab.sh`. A negative control only: a stable grandmaster and a worse clock must produce no finding.
- Verified from sources: the Announce field set and order (originTimestamp, currentUtcOffset, grandmasterPriority1, grandmasterClockQuality with clockClass, clockAccuracy and offsetScaledLogVariance, grandmasterPriority2, grandmasterIdentity, stepsRemoved, timeSource); the common header of 34 octets; the EtherType 0x88F7.
- Not verified in the sources used: the Announce message type value 0xB, the reserved octet after currentUtcOffset, the identity length of 8 octets, and the stepsRemoved and timeSource widths. The 802.1AS Announce body differs and is not read.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. The audit was run on the lab's reference frames in memory: six Announce frames (a grandmaster at priority1 128 and a worse clock at priority1 200) gave no finding, and the audit counted all six. The sender uses the same unverified layout as the audit, so this checks wiring and parsing only. No device or real PTP network was involved.

## Related

The other techniques in this family are listed in the [family index](README.md).
