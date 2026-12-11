# EtherCAT Frame Injection

**Family**: Industrial & Specialized L2 · **Priority**: P3

## What it abuses

EtherCAT (EtherType 0x88A4) carries process data through a chain of slave devices, which each read and write part of the frame as it passes. A frame that is injected into the chain, or a frame that is altered in transit, changes the outputs of the slaves.

## Protocols involved

- EtherCAT (IEC 61158, EtherType 0x88A4)

## Goal

Change the outputs of slave devices, by injecting process data frames.

## How it works

The attacker sends EtherCAT frames with the expected working counter and the expected commands. A slave that does not check the source applies the data to its outputs. The effect can be wrong motion or a wrong state in the process, which makes this attack a safety concern.

## What an auditor checks

- Check which devices are allowed on the EtherCAT segment.
- Test frame injection only in a lab with the process disconnected.
- Check whether the slaves verify the master.

## Defenses

- Segregation of EtherCAT segments.
- Safety functions that do not depend on a single network path.
- Monitoring of unexpected frames.

## Implementation

- Module: `src/macabre/attacks/ethercat_frame_injection.py`. Sends EtherCAT command frames (EtherType 0x88A4), one datagram per frame, with the command, index, logical or position address and data chosen by the operator. The working counter is sent as 0, and the module does not read the replies or know the slaves.
- Panel: `src/macabre/gui/ethercat_frame_injection_panel.py`, registered in the main window.
- Unit tests: `tests/test_ethercat_frame_injection.py` (19 tests).
- Lab script: `scripts/lab/ethercat_frame_injection_lab.sh`. Two namespaces on a veth pair; the receiver decodes the frame header and the datagram with its own parser and checks the command, the logical address and the data of three LWR frames.
- Verified from sources: EtherType 0x88A4; the 16-bit frame header (11-bit length, 1 reserved bit, 4-bit type, where type 1 is an EtherCAT command); the datagram header of 10 octets (command, index, address, LRCM, IRQ) followed by the data and a 2-octet working counter; the frame length counting the datagrams and not the EtherCAT header; the command codes NOP 0 to FRMW 14.
- Not verified in the sources used: the byte order of the address and the length fields (the module writes little-endian), the LRCM bit pattern for C and M (the module writes 0), and whether a slave rejects a frame whose working counter is 0 (the module sends 0). The module marks them.

## Lab validation

Not validated. The lab has not been run in the sandbox, which has no iproute2. The receiver's decoder was cross-checked against module frames: three LWR frames with indexes 1 to 3, address 0x00010000 and data 01020304 were decoded, and an APRD control frame was decoded with its own fields. The lab proves the frame layout on the wire, if run on a Linux host. It involves no slave and no master, so it does not show whether a slave acts on the data. Those need a real EtherCAT segment that you are authorized to test, with the machine de-energized or behind a safety system.

## Related

The other techniques in this family are listed in the [family index](README.md).
