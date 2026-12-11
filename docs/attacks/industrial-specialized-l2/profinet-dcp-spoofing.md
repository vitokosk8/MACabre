# PROFINET DCP Spoofing

**Family**: Industrial & Specialized L2 · **Priority**: P3

## What it abuses

PROFINET uses the Discovery and Configuration Protocol (DCP) on layer 2 to find devices and set their name and IP address. DCP Set requests are accepted from any device on the segment, so a host can rename or readdress a controller or a device.

## Protocols involved

- PROFINET DCP (EtherType 0x8892)
- PROFINET IO

## Goal

Rename or readdress devices in a control network.

## How it works

The attacker sends a DCP Set that changes the name or the IP address of a device. The device applies it and may stop communicating with its controller. Forged DCP responses can also make a tool show a false name or address for a device.

## What an auditor checks

- Test whether a DCP Set from an arbitrary host is accepted.
- Check which devices support a DCP lock or a permission setting.
- Check whether the change is logged.

## Defenses

- DCP filters on industrial switches.
- Segregation of the control network.
- Monitoring of DCP traffic.

## Implementation

- Module: `src/macabre/attacks/profinet_dcp_spoofing.py`. Sends unsolicited DCP Identify responses (EtherType 0x8892, FrameID 0xFEFF) with a station name, vendor ID, device ID and IPv4 address chosen by the operator. The blocks are the Device ID block (option 2, suboption 3), the station name block and the IP block.
- Panel: `src/macabre/gui/profinet_dcp_spoofing_panel.py`, registered in the main window.
- Unit tests: `tests/test_profinet_dcp_spoofing.py` (12 tests).
- Lab script: `scripts/lab/profinet_dcp_spoofing_lab.sh`. Two namespaces on a veth pair; the receiver decodes the DCP header and the device and name blocks with its own parser.
- The module does not listen for Identify requests: the responses are unsolicited.
- Verified from sources: EtherType 0x8892; FrameIDs 0xFEFD, 0xFEFE and 0xFEFF; Identify service ID 0x05; service type 0 for request and 1 for response; the 4-octet Xid; the 2-octet response delay; the DCP data length; the Device ID block with a 6-octet length that includes the BlockInfo; the multicast Identify address 01:0e:cf:00:00:00.
- Not verified against the standard text: the option and suboption codes for the station name (2/2) and the IP address (1/2); the response delay value to use in a response (the module sends 0); the padding of odd-length blocks (the module pads after the value).

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. The receiver's decoder was cross-checked against a module frame (74 octets, device ID 0x0301, station name MACabre-device). The lab proves the response layout on the wire, if run on a Linux host. It involves no DCP client or device, so it cannot show whether a client records or configures the named device.

## Related

The other techniques in this family are listed in the [family index](README.md).
