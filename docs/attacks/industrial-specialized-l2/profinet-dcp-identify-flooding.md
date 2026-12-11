# PROFINET DCP Identify Flooding

**Family**: Industrial & Specialized L2 · **Priority**: P3

## What it abuses

DCP Identify requests ask every device on the segment to reply with its identity. A high rate of Identify requests makes each device spend time on replies, which is a discovery flood in the PROFINET network.

## Protocols involved

- PROFINET DCP (EtherType 0x8892)

## Goal

Load devices with identification requests, which can disturb their timing.

## How it works

The attacker sends Identify requests at a high rate, and each device answers. The devices' processing and the replies' traffic grow. In a control network, this can disturb the cyclic traffic that has timing requirements.

## What an auditor checks

- Measure the devices' response times under an Identify stream.
- Check whether the cyclic traffic keeps its timing.
- Check whether the switch rate-limits DCP.

## Defenses

- Rate limits for DCP on industrial switches.
- Separation of cyclic and acyclic traffic.
- Monitoring of discovery traffic.

## Implementation

- Module: `src/macabre/attacks/profinet_dcp_identify_flooding.py`. Sends a stream of DCP Identify requests (EtherType 0x8892, FrameID 0xFEFE) to the DCP multicast address 01:0e:cf:00:00:00, one per interval, each with a new Xid. The module does not read the replies.
- Panel: `src/macabre/gui/profinet_dcp_identify_flooding_panel.py`, registered in the main window.
- Unit tests: `tests/test_profinet_dcp_identify_flooding.py` (14 tests).
- Lab script: `scripts/lab/profinet_dcp_identify_flooding_lab.sh`. Two namespaces on a veth pair; the receiver decodes the request headers and the selector block with its own parser and counts the distinct Xids.
- Verified from sources: EtherType 0x8892; FrameIDs 0xFEFD, 0xFEFE and 0xFEFF; Identify service ID 0x05; service type 0 for request; the 4-octet Xid; the 2-octet response delay; the DCP data length; the multicast Identify address 01:0e:cf:00:00:00.
- Not verified against the standard text: the "All" selector option and suboption (0xFF/0xFF), the request response delay (the module sends 0x0080), and whether the selector block carries no value (the module sends BlockInfo only).

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. The receiver's decoder was cross-checked against 20 module frames (20 distinct Xids decoded; a frame with the wrong DCP data length was ignored). The lab proves the request stream on the wire, if run on a Linux host. It involves no device and no DCP client, so it measures no response time, processing load or effect on cyclic traffic. Those need a real PROFINET segment.

## Related

The other techniques in this family are listed in the [family index](README.md).
