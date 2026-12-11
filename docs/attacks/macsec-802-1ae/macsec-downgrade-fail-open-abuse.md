# MACsec Downgrade / Fail-Open Abuse

**Family**: MACsec / IEEE 802.1AE · **Priority**: P3

## What it abuses

MACsec can be required on a port, or it can be optional. When MKA fails, a port configured to fail open passes traffic in clear, so an attacker who breaks the key agreement can make the link unprotected without anyone noticing.

## Protocols involved

- IEEE 802.1AE (MACsec)
- IEEE 802.1X-2010 (MKA)

## Goal

Make a link carry clear traffic when MACsec fails, so that the traffic can be read.

## How it works

The attacker disrupts the MKA exchange. A port that accepts clear traffic when MACsec is not established carries the frames unencrypted. The downgrade is silent unless the switch logs it, so the audit checks the policy and the log.

## What an auditor checks

- Check the policy for a failed MKA on each port.
- Test the port behavior when MKA is disrupted.
- Check whether a fallback is logged and alerted.

## Defenses

- Strict mode that drops traffic when MACsec is not established.
- Alerts on any port that carries clear traffic.
- Monitoring of MACsec state.

## Implementation

- Module: `src/macabre/attacks/macsec_downgrade_fail_open.py`. Sends plain Ethernet II frames with no SecTAG, an EtherType and payload chosen by the operator, and no key. EtherType 0x88E5 is refused, because it belongs to the SCI and replay modules.
- Panel: `src/macabre/gui/macsec_downgrade_fail_open_panel.py`, registered in the main window.
- Unit tests: `tests/test_macsec_downgrade_fail_open.py` (8 tests).
- Lab script: `scripts/lab/macsec_downgrade_fail_open_lab.sh`. Two namespaces on a veth pair; the receiver checks the EtherType and payload of each frame with its own parser.
- Whether a port that should require MACsec forwards these frames depends on its configuration, not on the frame. The module does not check that decision; the observer on the other side of the segment must.
- Verified from sources: only the Ethernet II layout. Not verified: the forwarding behaviour of any real port.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. The receiver's match rule was checked by hand against a module frame (EtherType 0x0800, payload at octet 14, 37 octets). The lab proves the plain frame layout on the wire, if run on a Linux host. It involves no MACsec port, so it cannot show whether one forwards unprotected frames.

## Related

The other techniques in this family are listed in the [family index](README.md).
