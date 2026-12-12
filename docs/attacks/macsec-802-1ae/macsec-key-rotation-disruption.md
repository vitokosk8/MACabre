# MACsec Key Rotation Disruption

**Family**: MACsec / IEEE 802.1AE · **Priority**: P3

## What it abuses

MACsec uses short-lived secure association keys (SAK) that are rotated by the MKA agreement. Disrupting the rotation leaves the peers with keys that do not match, or with an expired key, so the link drops until a new agreement completes.

## Protocols involved

- IEEE 802.1X-2010 (MKA, SAK distribution)
- IEEE 802.1AE

## Goal

Break key rotation, so that the link drops and stays down.

## How it works

The attacker interferes with the MKA messages that carry the new SAK. One peer switches to a key the other has not accepted, and frames fail their integrity check. The link is down until the peers agree again, and repeated disruption keeps it down.

## What an auditor checks

- Measure the rotation interval.
- Disrupt a rotation in a lab and time the recovery.
- Check whether the peers log the mismatch.

## Defenses

- Rotation intervals that match the risk.
- Automatic recovery in the MKA implementation.
- Monitoring of key age and rotation failures.

## Implementation

- Module: `src/macabre/attacks/mka_sak_rotation_audit.py`. A passive audit. It reads the Distributed SAK parameter sets of MKPDUs on EtherType 0x888E and reports a SAK sent by a source that does not advertise the Key Server bit, a Key Number that goes down for one source, and a Key Number that comes back with different wrapped SAK bytes. It never recovers, unwraps or derives a key, never builds an MKPDU and never sends anything.
- Panel: `src/macabre/gui/mka_sak_rotation_audit_panel.py`. Sends nothing.
- Unit tests: `tests/test_mka_sak_rotation_audit.py` (15 tests).
- Lab script: `scripts/lab/mka_sak_rotation_audit_lab.sh`. A negative control only: a clean rotation from one Key Server, and a peer that sends only its Basic Parameter Set, must produce no finding. The non-Key-Server case is covered by unit tests on in-memory frames.
- Verified from sources: the Distributed SAK parameter set type 4 and the other Table 11-7 types; the Key Number as a 4-octet value; the AES key wrap of the SAK as 24 octets; the optional 8-octet MACsec Cipher Suite for cipher suites other than GCM-AES-128; the Distributed AN and confidentiality offset as fields of the set.
- Not verified in the sources used: the order of the fields inside the Distributed SAK body, the parameter set header (type octet plus a 2-octet body length), the Basic Parameter Set body length, and the width of the Distributed AN. The module marks them.
- Scope: this audit covers the Key Server and Key Number parts of key rotation. It does not cover SAK Use parameter sets, so disruption of the transmit and receive switch-over is not covered.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. The audit was run on the lab's reference frames in memory: six frames (three Distributed SAK sets from one Key Server, three Basic-only frames from a peer) gave no finding, and the audit counted all six. The sender uses the same unverified layout as the audit, so this checks wiring and parsing only. It does not show that the audit detects rotation disruption on a real MKA deployment.

## Related

The other techniques in this family are listed in the [family index](README.md).
