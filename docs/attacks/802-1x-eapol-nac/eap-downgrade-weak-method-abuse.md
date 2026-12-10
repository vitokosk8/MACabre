# EAP Downgrade / Weak Method Abuse

**Family**: 802.1X / EAPOL / NAC · **Priority**: P3

## What it abuses

EAP is a framework with many methods, and an authenticator that offers a weak method, or accepts a downgrade, lets an attacker authenticate with a method that leaks or can be cracked. The attacker can then obtain the credential of a legitimate user.

## Protocols involved

- EAP (RFC 3748)
- EAP-MD5, EAP-PAP and other legacy methods
- RADIUS (RFC 2865)

## Goal

Make the exchange use a weak method, so that the attacker obtains a credential it can attack offline.

## How it works

The attacker answers the EAP method proposal with a legacy method, such as one that sends a hashed or plaintext credential. The authenticator accepts it, and the attacker captures material it can use offline. The attack depends on the authenticator allowing legacy methods.

## What an auditor checks

- List the methods the server accepts.
- Test whether a client can be made to use a legacy method.
- Check whether the server reports the method used in its logs.

## Defenses

- Disable legacy methods on the server.
- Require server certificate validation on clients.
- Monitoring of the methods used on each port.

## Implementation

- Module: `src/macabre/attacks/eap_downgrade_weak_method.py`, panel `EAP Downgrade / Weak Method Abuse`.
- EAPOL-Start, then an EAP-Response/Identity with the identity the operator gives, then, when the authenticator proposes a method above identity, an EAP-Response/Nak (type 3) that proposes the legacy method type the operator chooses (MD5, type 4, by default).
- The module completes no method and sends no credential. It stops after the Nak and reports what the authenticator proposed.
- Unit tests: `tests/test_eap_downgrade_weak_method.py` (13 tests, including the Nak bytes on the wire).

## Lab validation

`scripts/lab/eap_downgrade_weak_method_lab.sh` runs the exchange over a direct veth link against a test authenticator, which answers EAPOL-Start with an identity request and then proposes EAP-TLS (type 13), repeating each request once a second. Exit 1 means the test authenticator received the identity answer and a Nak proposing MD5. The test authenticator is not a RADIUS server and makes no decision. The lab has not been run yet.

Not tested: whether any real authenticator or RADIUS server accepts a Nak for MD5, whether it then sends an MD5 challenge, or whether it logs the method.

## Related

The other techniques in this family are listed in the [family index](README.md).
