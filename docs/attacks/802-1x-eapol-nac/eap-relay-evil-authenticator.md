# EAP Relay / Evil Authenticator

**Family**: 802.1X / EAPOL / NAC · **Priority**: P3

## What it abuses

EAP exchanges can be relayed: an attacker sits between a supplicant and a real authenticator and forwards the exchange, or it presents a fake authenticator that collects credentials from a supplicant that does not check the server.

## Protocols involved

- EAP (RFC 3748)
- IEEE 802.1X
- RADIUS (RFC 2865)

## Goal

Pass authentication through the attacker, or collect credentials from a client that does not check the server.

## How it works

The attacker forwards EAP messages from a supplicant to the real authenticator and back, so the supplicant believes it is authenticated through a path it controls. Or the attacker offers its own authenticator and records what the supplicant sends. Clients that do not validate the server certificate are exposed.

## What an auditor checks

- Test whether clients validate the authentication server.
- Check whether an exchange can be relayed over another link.
- Check the server certificate configuration.

## Defenses

- Mandatory server certificate validation on supplicants.
- Strong EAP methods with mutual authentication.
- Monitoring of authentication servers.

## Implementation

- Module: `src/macabre/attacks/eap_evil_authenticator.py`. Steps: EAP-Request/Identity (id 1) to the chosen supplicant MAC, wait for its identity response, then EAP-Request for the chosen method type (EAP-TLS, 13, by default) with id 2, wait for its answer and record the answer's type. Relay to a real authenticator is not implemented; no method is completed and no credential is sent.
- Unit tests: `tests/test_eap_evil_authenticator.py` (13 tests).
- Lab script: `scripts/lab/eap_evil_authenticator_lab.sh`. Exchange check against a test supplicant over a direct veth link. Not run yet.

## Lab validation

Not validated. The lab proves that the identity request and the method request reach a test supplicant from the fake authenticator role, and that its identity and method answers come back to the attacker port. The test supplicant checks no server, so whether a real supplicant accepts an authenticator it does not know is not tested. The relay part needs two links and a real authenticator and server, and is not implemented. No real supplicant has been tested.

## Related

The other techniques in this family are listed in the [family index](README.md).
