"""MACsec SCI spoofing: send 802.1AE frames that claim another secure channel identifier.

MACsec (IEEE 802.1AE) identifies a secure channel by its Secure Channel Identifier (SCI). The SCI
is carried in the SecTAG, after the EtherType, when the SC bit of the TCI is set. A receiver
looks the SCI up in its secure channels and uses the association and packet number to find the
key for that channel. A frame whose SCI the receiver does not know is a candidate for an unknown-SCI
counter or a drop, before the integrity check (ICV) is attempted.

This module sends MACsec frames from the operator's port with the SCI, the end station bit, the
association number, the packet number and the encryption flags the operator chooses. The payload
and the 16-octet ICV are not produced by any key: they are placeholders. A frame that claims a known
SCI would fail the ICV check, so the probe is designed to show how the receiver handles an unknown
SCI. The module does not run key agreement (MKA) and does not check whether any port accepts the
frame. The effect is seen on the receiver: its unknown-SCI and integrity counters, and its logs.

Frame layout: Ethernet II, EtherType 0x88E5, then the SecTAG of 14 octets: TCI and AN (1 octet),
short length (1 octet, 0 here), packet number (4 octets, must not be zero), SCI (8 octets, MAC address then
2-octet port identifier), then the payload and a 16-octet ICV.

Verified from sources: EtherType 0x88E5; SecTAG fields and order (TCI/AN, SL, PN, SCI); TCI bits
ES 0x40, SC 0x20, SCB 0x10, E 0x08, C 0x04 (IEEE 802.1AE clause 9.5 as quoted by tcpdump); 16-octet
default ICV length (tcpdump). Not verified against the standard text: the split of the SCI into a
6-octet MAC and a 2-octet port identifier, and the handling of an unknown SCI by a real receiver.

Intended only for networks you own or are explicitly authorized to test.
"""

from __future__ import annotations

import struct
import threading
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

from scapy.all import Ether, sendp
from scapy.packet import Packet, Raw

from macabre.attacks.common import Runner, normalize_unicast_mac, read_interface_mac, run_command

ETHERTYPE_MACSEC = 0x88E5
TCI_ES = 0x40
TCI_SC = 0x20
TCI_E = 0x08
TCI_C = 0x04
ICV_LENGTH = 16
MAX_PORT = 0xFFFF
MAX_PN = 0xFFFFFFFF
MAX_COUNT = 20
MAX_INTERVAL_SECONDS = 10.0
PAYLOAD = b"MACabre SCI probe"


@dataclass(frozen=True)
class SciConfig:
    iface: str                        # operator interface, on the MACsec segment under test
    sci_mac: str = ""                 # SCI MAC to claim; empty = this interface's MAC
    sci_port: int = 1                 # SCI port identifier, 0 to 65535
    end_station: bool = False         # set the ES bit
    association: int = 0              # association number, 0 to 3
    packet_number: int = 1            # first packet number, 1 to 2^32 - 1 (zero is not allowed)
    encrypt: bool = True              # set the E and C bits
    destination: str = "ff:ff:ff:ff:ff:ff"  # Ethernet destination
    source_mac: str = ""              # Ethernet source; empty = this interface's MAC
    count: int = 3                    # frames to send
    interval: float = 1.0             # seconds between frames
    dry_run: bool = False             # build frames but do not send them

    def __post_init__(self) -> None:
        if self.sci_mac:
            normalize_unicast_mac(self.sci_mac)
        if not 0 <= self.sci_port <= MAX_PORT:
            raise ValueError("The SCI port identifier must be between 0 and 65535.")
        if not 0 <= self.association <= 3:
            raise ValueError("The association number must be between 0 and 3.")
        if not 1 <= self.packet_number <= MAX_PN:
            raise ValueError("The packet number must be between 1 and 4294967295.")
        if self.source_mac:
            normalize_unicast_mac(self.source_mac)
        if not 1 <= self.count <= MAX_COUNT:
            raise ValueError(f"The count must be between 1 and {MAX_COUNT}.")
        if self.packet_number + self.count - 1 > MAX_PN:
            raise ValueError("The packet numbers would pass 4294967295; lower the first packet number or the count.")
        if not 0 < self.interval <= MAX_INTERVAL_SECONDS:
            raise ValueError(f"The interval must be between 0 and {MAX_INTERVAL_SECONDS:g} seconds.")


@dataclass
class SciStats:
    frames: int = 0
    source_mac: str = ""
    sci: str = ""
    status: str = ""


def build_sectag(sci_mac: bytes, sci_port: int, end_station: bool, association: int,
                 packet_number: int, encrypt: bool) -> bytes:
    """SecTAG with the SC bit set: TCI/AN, SL = 0, PN (4 octets), SCI (MAC + 2-octet port)."""
    tci = TCI_SC | (TCI_ES if end_station else 0) | ((TCI_E | TCI_C) if encrypt else 0)
    return (
        bytes([tci | (association & 0x03), 0x00])
        + struct.pack(">I", packet_number)
        + sci_mac
        + struct.pack(">H", sci_port)
    )


def build_sci_frame(source_mac: str, destination: str, sci_mac: str, sci_port: int, end_station: bool,
                    association: int, packet_number: int, encrypt: bool) -> Packet:
    """Ethernet II frame with a MACsec SecTAG, placeholder payload and placeholder ICV."""
    sci = bytes.fromhex(normalize_unicast_mac(sci_mac).replace(":", ""))
    tag = build_sectag(sci, sci_port, end_station, association, packet_number, encrypt)
    return (
        Ether(src=normalize_unicast_mac(source_mac), dst=destination, type=ETHERTYPE_MACSEC)
        / Raw(load=tag + PAYLOAD + bytes(ICV_LENGTH))
    )


def format_sci(sci_mac: str, sci_port: int) -> str:
    return f"{normalize_unicast_mac(sci_mac)}/{sci_port}"


def run_macsec_sci(
    config: SciConfig,
    stop_event: threading.Event,
    on_progress: Callable[[SciStats], None],
    run: Runner | None = None,
    send: Callable[..., Any] | None = None,
) -> SciStats:
    """Send `count` MACsec frames claiming the configured SCI, unless `stop_event` is set."""
    run = run or run_command
    send = send or sendp
    mac = normalize_unicast_mac(config.source_mac) if config.source_mac else read_interface_mac(config.iface, run)
    sci_mac = config.sci_mac or mac
    sci = format_sci(sci_mac, config.sci_port)

    if config.dry_run:
        stats = SciStats(
            source_mac=mac,
            sci=sci,
            status=f"Dry run: would send {config.count} MACsec frame(s) claiming SCI {sci}. Nothing sent.",
        )
        on_progress(replace(stats))
        return stats

    stats = SciStats(source_mac=mac, sci=sci)
    pn = config.packet_number
    while not stop_event.is_set() and stats.frames < config.count:
        send(
            build_sci_frame(mac, config.destination, sci_mac, config.sci_port, config.end_station,
                            config.association, pn, config.encrypt),
            iface=config.iface,
            verbose=False,
        )
        stats.frames += 1
        pn += 1
        on_progress(replace(stats))
        stop_event.wait(config.interval)
    stats.status = (
        f"Sent {stats.frames} MACsec frame(s) claiming SCI {sci}. Check the receiver's unknown-SCI and "
        "integrity counters and its logs."
    )
    on_progress(replace(stats))
    return stats
