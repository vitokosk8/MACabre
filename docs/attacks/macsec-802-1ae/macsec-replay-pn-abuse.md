# MACsec Replay / PN Abuse

**Family**: MACsec / IEEE 802.1AE · **Priority**: P3

## What it abuses

MACsec frames carry a packet number (PN) that increases with each frame. A receiver in replay-protection mode drops frames with a PN it has already seen, which stops an attacker from repeating captured frames. The protection depends on the mode and on the window allowed.

## Protocols involved

- IEEE 802.1AE (MACsec packet number and replay protection)

## Goal

Repeat captured protected frames, where replay protection is weak.

## How it works

The attacker captures MACsec frames and sends them again. A receiver with replay protection drops them because their packet numbers are old. A receiver with a large window, or without replay protection, accepts some of them, which is the gap the audit checks.

## What an auditor checks

- Capture MACsec frames in a lab and replay them.
- Check the replay protection mode and the window.
- Check how the switch handles frames with an old PN.

## Defenses

- Replay protection enabled with a window of zero where supported.
- Rekey before the packet numbers approach their limit.
- Monitoring of replay drops.

## Implementation

- Module: `src/macabre/attacks/macsec_replay_pn_abuse.py`. Sends the SecTAG frames of the SCI module with a packet number pattern chosen by the operator: `repeat` (the same PN each time), `rewind` (PNs going backwards from the start) or `jump` (a PN moved forward by a module step of 1,000,000). Every PN must stay between 1 and 4294967295.
- Panel: `src/macabre/gui/macsec_replay_pn_abuse_panel.py`, registered in the main window.
- Unit tests: `tests/test_macsec_replay_pn_abuse.py` (12 tests).
- Lab script: `scripts/lab/macsec_replay_pn_abuse_lab.sh`. Two namespaces on a veth pair; the receiver decodes the PN of each frame with its own parser.
- No key is used, and the payload and ICV are placeholders. A real receiver checks the ICV before the replay window, so these frames are discarded on the integrity check. The probe shows how the receiver counts and logs them, not whether its replay window accepts or rejects a valid frame.
- Verified from sources: the PN is a 4-octet SecTAG field used to protect against replay. Not verified against the standard text: the replay window size and the order of the receiver's checks; the jump step is a module choice.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. Its receiver decoder was cross-checked against module frames with packet numbers 10, 9 and 8. The lab proves the frame layout and the order of the packet numbers on the wire, if run on a Linux host. It involves no MACsec receiver, so it cannot show how a repeated or old PN is handled.

## Related

The other techniques in this family are listed in the [family index](README.md).
