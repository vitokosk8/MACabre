# MKA Peer Impersonation

**Family**: MACsec / IEEE 802.1AE · **Priority**: P3

## What it abuses

MACsec Key Agreement (MKA) lets two MACsec peers agree on keys over EAPOL. The peers identify each other with a connectivity association key (CAK) and a connectivity association name (CKN). A device that holds a copied CAK or CKN can join the agreement as a peer.

## Protocols involved

- IEEE 802.1X-2010 (MKA, Clause 9)
- IEEE 802.1AE (MACsec)
- EAPOL

## Goal

Join a MACsec key agreement as a peer, and obtain the keys of the connectivity association.

## How it works

The attacker sends MKA messages with a known CKN and a valid-looking key exchange. If the key material is a shared secret that the attacker holds, the peer accepts the attacker as a member of the connectivity association and may send it the secure channel key.

## What an auditor checks

- Check whether MKA uses pre-shared keys or certificates.
- Check which devices hold the CAK.
- Test whether a peer with a copied CKN is accepted.

## Defenses

- Certificate-based MKA where supported.
- Unique CAKs per link, rotated regularly.
- Monitoring of MKA peers.

- Module: `src/macabre/attacks/mka_audit.py`. A passive audit that reads MKPDUs on EtherType 0x888E without the CAK. It reports a Member Identifier advertised from two source MACs, a message number that goes down for one source, and, if the operator lists them, CAK names that were not expected. It never builds, sends or changes an MKPDU, never derives keys and never checks an ICV.
- Panel: `src/macabre/gui/mka_audit_panel.py`, registered under this name and under MKA Negotiation Disruption. Sends nothing.
- Unit tests: `tests/test_mka_audit.py` (18 tests).
- Lab script: `scripts/lab/mka_audit_lab.sh`. A negative control only: two legitimate peers with different MIs and one Key Server must produce no finding. Impersonation is not generated on the wire; it is covered by unit tests on in-memory frames.
- Verified from sources: EtherType 0x888E; the Basic Parameter Set fields (MKA version, Key Server Priority, Key Server bit, MACsec Desired, capability, Actor MI, Actor MN, algorithm agility, CKN); the parameter set types of Table 11-7; that MKPDUs are not confidentiality protected; that participants check other MKPDUs for duplicate use of their own MI.
- Not verified in the sources used: the EAPoL packet type for MKA (0x05), the MKPDU offset (4 octets after the EAPoL header), the flags octet layout, the MI length (12 octets), the MN length (4 octets) and the algorithm agility length (4 octets). The module marks them.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. The audit was run on the lab's reference frames in memory: six frames from two legitimate peers gave no finding, and the audit counted all six. The sender uses the same unverified layout as the audit, so this checks wiring and parsing only. It does not show that the audit detects impersonation on a real MKA deployment.

## Related

The other techniques in this family are listed in the [family index](README.md).
