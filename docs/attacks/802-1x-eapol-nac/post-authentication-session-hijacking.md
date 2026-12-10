# Post-Authentication Session Hijacking

**Family**: 802.1X / EAPOL / NAC · **Priority**: P3

## What it abuses

Once a supplicant is authorized, the port trusts the traffic that comes from its MAC address. An attacker that takes over that address after authorization, usually by cloning it or by waiting for the host to go quiet, inherits the authorization without authenticating.

## Protocols involved

- IEEE 802.1X
- MAC learning on the authenticated port

## Goal

Use an authorized port, by taking the MAC address of the host that authenticated.

## How it works

The authenticated host goes offline or is powered down. The attacker connects to the same port, takes its MAC address, and sends traffic. The switch still treats the port as authorized, and the attacker uses the session until the authorization expires or the real host returns.

## What an auditor checks

- Test whether a second host with the same MAC on the port keeps the authorization.
- Check the reauthentication period and the aging of the MAC.
- Check whether the switch logs the MAC change.

## Defenses

- Periodic reauthentication with short intervals.
- MACsec, which binds frames to a key.
- Port security and monitoring of MAC changes.

## Implementation

- Module: `src/macabre/attacks/post_authentication_session_hijacking.py`. Sends gratuitous ARP announcements whose Ethernet and ARP sender fields are the authorized host's MAC and IP (the frame builder is reused from the gratuitous ARP module). The operator's own MAC is not used. The stop event is checked before each announcement.
- The module does not check port authorization. The effect is read on the switch: the victim MAC's entry in the MAC table, and the port's authorization state.
- Unit tests: `tests/test_post_authentication_session_hijacking.py` (14 tests).
- Lab script: `scripts/lab/post_authentication_session_hijacking_lab.sh`. A Linux bridge with three ports; the authorized host sends one frame, goes quiet, and the attacker announces its identity. The lab checks that the bridge moves the victim MAC to the attacker port. Not run yet.

## Lab validation

Not validated. The lab proves that the bridge learns the victim MAC on the attacker port after the takeover, where it was on the victim port before. A Linux bridge has no 802.1X, so it does not show that a port stays authorized. That needs a switch with 802.1X or MAC authentication, an authorized supplicant that goes quiet, and the port's authorization state read before and after the takeover. No switch or supplicant has been tested.

## Related

The other techniques in this family are listed in the [family index](README.md).
