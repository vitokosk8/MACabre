# IEC 61850 GOOSE Spoofing

**Family**: Industrial & Specialized L2 · **Priority**: P3

## What it abuses

GOOSE (Generic Object Oriented Substation Event, EtherType 0x88B8) sends status and command messages to many devices at once, using multicast. A receiver accepts a GOOSE message if its identity and values are valid, so a forged GOOSE can open or close a breaker in the substation.

## Protocols involved

- IEC 61850-8-1 (GOOSE)
- IEEE 802.1Q (priority and VLAN tags)

## Goal

Send a substation command that the receivers act on.

## How it works

The attacker sends GOOSE messages with the identifiers and values the receivers expect. A receiver that acts on the first valid message applies the command. The audit checks which devices accept GOOSE from unknown sources, and whether the messages are authenticated.

## What an auditor checks

- List the GOOSE publishers and subscribers.
- Check whether GOOSE is authenticated in the design.
- Test the effect of an unexpected GOOSE only in a lab.

## Defenses

- Authenticated GOOSE where the standard profile supports it.
- Segregation of substation VLANs.
- Monitoring of GOOSE state and sequence numbers.

## Implementation

- Module: `src/macabre/attacks/iec61850_goose_spoofing.py`, spoof mode. Sends GOOSE frames (EtherType 0x88B8, multicast 01-0C-CD-01-xx-xx) that claim a chosen gocbRef, datSet, goID and APPID, with a status number (stNum) that rises by one per frame, sqNum 0 and a boolean value.
- Panel: `src/macabre/gui/iec61850_goose_spoofing_panel.py`, registered in the main window under both GOOSE names; the Mode field selects spoof or replay.
- Unit tests: `tests/test_iec61850_goose_spoofing.py` (25 tests, shared with the replay page).
- Lab script: `scripts/lab/iec61850_goose_spoofing_lab.sh`. Two namespaces on a veth pair; the receiver decodes the GOOSE header and the goosePDU with its own parser and checks three frames with stNum 5 to 7.
- Verified from sources: EtherType 0x88B8; the 01-0C-CD multicast range with 01 as the GOOSE datagram type; the APPID, Length, Reserved 1 and Reserved 2 fields; the APDU field tags 0x80 to 0x87; the boolean as one octet, 0 for FALSE.
- Not verified in the sources used: the goosePDU tag (the sources disagree, 0x61 or 0x81), the tags confRev (0x88) and allData (0xAB), the integer encoding (the module writes length 4; a table in the standard lists 5), the start point of the Length field, the quality octet of t, and the simulation bit in Reserved 1 (the module sets only the APDU simulation field). The module marks them.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. The receiver's decoder was cross-checked against three module frames: stNum 5, 6 and 7 with sqNum 0 and the value TRUE were decoded. The lab proves the frame layout on the wire, if run on a Linux host. It involves no IED and no subscriber, so it does not show whether a subscriber accepts or acts on the frames. Those need a lab bus with the primary equipment disconnected.

## Related

The other techniques in this family are listed in the [family index](README.md).
