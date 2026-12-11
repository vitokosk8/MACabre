# PTP / IEEE 1588 Spoofing

**Family**: Industrial & Specialized L2 · **Priority**: P3

## What it abuses

The Precision Time Protocol (PTP, IEEE 1588) synchronizes clocks with timing messages. Those messages are not authenticated in the default profiles, so a device that sends forged Sync or Follow_Up messages can shift the time that clients believe.

## Protocols involved

- IEEE 1588 (PTP, layer 2 transport EtherType 0x88F7)
- IEEE 802.1AS (gPTP profile)

## Goal

Shift the clocks of the clients, by sending a false timing offset.

## How it works

The attacker sends Sync and Follow_Up messages with a chosen offset. A client that accepts them adjusts its clock to the offset. Systems that depend on accurate time, such as logging, sampled measurements or control loops, then operate on a wrong time base.

## What an auditor checks

- Check which PTP profile is used and whether authentication is enabled.
- Test whether a forged offset from an unexpected port is accepted.
- Check the clock offset alarms.

## Defenses

- PTP authentication where the profile supports it.
- Dedicated timing VLANs.
- Monitoring of clock offsets against a second source.

## Implementation

- Module: `src/macabre/attacks/ptp_ieee1588_spoofing.py`. Sends PTP two-step exchanges (EtherType 0x88F7, multicast 01-1B-19-00-00-00): a Sync with a zero origin timestamp and a Follow_Up whose precise origin timestamp is the claimed time, shifted by the offset the operator chooses. One-step mode sends one Sync that carries the claimed time. The module does not run the delay measurement and does not read replies.
- Panel: `src/macabre/gui/ptp_ieee1588_spoofing_panel.py`, registered in the main window. It is not the grandmaster attack: it sends no Announce messages.
- Unit tests: `tests/test_ptp_ieee1588_spoofing.py` (24 tests).
- Lab script: `scripts/lab/ptp_ieee1588_spoofing_lab.sh`. Two namespaces on a veth pair; the receiver decodes the common header and body with its own parser, and checks three exchanges with sequence numbers 0 to 2 and a Follow_Up timestamp of 1700000005 s.
- Verified from sources: EtherType 0x88F7; the multicast 01-1B-19-00-00-00 and the peer-delay address 01-80-C2-00-00-0E; the 34-octet common header with transportSpecific and messageType in the first octet and versionPTP in the second; the messageType values Sync 0, Delay_Req 1, Follow_Up 8, Delay_Resp 9, Signaling 0xC and Management 0xD; versionPTP 2; messageLength counting the whole message; the TWO_STEP flag at bit 1 of the first flagField octet; the correctionField as 8 octets.
- Not verified in the text retrieved: the 10-octet timestamp layout (48-bit seconds and 32-bit nanoseconds, as the module writes it), the size of sourcePortIdentity (10 octets as written), the controlField values (Sync 0 and Follow_Up 2 come from an older profile), transportSpecific (the module writes 0 for plain IEEE 1588; one source says a fixed 0x01 octet follows the EtherType on PTP over Ethernet, which the module does not model), and logMessageInterval (the module writes 0). The module marks them.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. The receiver's decoder was cross-checked against module messages: three Sync messages with the two-step flag and three Follow_Up messages with the claimed time 1700000005000000000 ns were decoded. The lab proves the message layout on the wire, if run on a Linux host. It involves no master and no client, so it does not show whether a clock moves or raises an alarm. Those need a real PTP segment and a client you are authorized to test.

## Related

The other techniques in this family are listed in the [family index](README.md).
