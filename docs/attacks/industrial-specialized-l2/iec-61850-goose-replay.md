# IEC 61850 GOOSE Replay

**Family**: Industrial & Specialized L2 · **Priority**: P3

## What it abuses

GOOSE messages carry a state number (stNum) and a sequence number (sqNum). A receiver uses them to detect new state changes and to reject old messages. A replayed GOOSE message that is accepted again repeats an old command.

## Protocols involved

- IEC 61850-8-1 (GOOSE state and sequence numbers)

## Goal

Repeat an old substation command, by replaying captured messages.

## How it works

The attacker records GOOSE messages and sends them again later. A receiver that does not check the numbers acts on the old state. The audit checks the receivers' logic for stale and repeated messages.

## What an auditor checks

- Record GOOSE traffic and replay it in a lab.
- Check how receivers handle a repeated stNum or sqNum.
- Check the time-to-live of each GOOSE message.

## Defenses

- Receivers that check stNum and sqNum strictly.
- Authenticated GOOSE where supported.
- Monitoring of sequence number anomalies.

## Implementation

- Module: `src/macabre/attacks/iec61850_goose_spoofing.py`, replay mode. The operator provides an old state (stNum, sqNum and value), and the module sends the same frame several times. It does not capture traffic from the wire, so a replay here is a re-send of a state the operator supplies.
- Panel: `src/macabre/gui/iec61850_goose_spoofing_panel.py`, registered in the main window under both GOOSE names.
- Unit tests: `tests/test_iec61850_goose_spoofing.py` (25 tests). The replay tests check that the frames are byte-identical.
- Lab: the lab in `scripts/lab/iec61850_goose_spoofing_lab.sh` runs spoof mode only. Replay mode is covered at the frame level by the unit tests, not on the wire.
- Verified and not verified fields are the same as the spoofing page: see that page for the list.

## Lab validation

Not validated. The replay mode was not run on a wire in the sandbox. The unit tests show the frames are byte-identical, which is the replay behaviour the module builds. A replay that a subscriber accepts depends on its stNum and sqNum tracking, which the lab does not model. A test that proves a subscriber rejects or accepts a replay needs a real IED or a subscriber, with the primary equipment disconnected.

## Related

The other techniques in this family are listed in the [family index](README.md).
