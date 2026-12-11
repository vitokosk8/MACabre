"""MACsec downgrade / fail-open abuse: send unprotected frames onto a segment that should be MACsec-only.

A port that requires MACsec (IEEE 802.1AE) should discard frames that are not protected by a SecTAG.
A permissive or fail-open configuration lets such frames through, which downgrades the protection of
the segment: traffic that should be encrypted and authenticated crosses it in the clear.

This module sends plain Ethernet II frames from the operator's port, with an EtherType and a payload
the operator chooses and no SecTAG. The frames carry no key and no integrity value, so their only
purpose is to see whether the port that should require MACsec forwards them. The decision to forward
or discard is taken by the port's configuration, not by the frame format. The module does not check
that decision: the observer on the other side of the segment must check it.

Frame layout: Ethernet II with the chosen EtherType and payload. EtherType 0x88E5 is refused, because a
frame with that EtherType would be read as a MACsec frame and belongs to the SCI and replay modules.

Verified from sources: none beyond the Ethernet II layout. The receiver's forwarding decision depends on
the device's configuration and is not verified here.

Intended only for networks you own or are explicitly authorized to test.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

from scapy.all import Ether, sendp
from scapy.packet import Packet, Raw

from macabre.attacks.common import Runner, normalize_unicast_mac, read_interface_mac, run_command

ETHERTYPE_MACSEC = 0x88E5
MAX_COUNT = 20
MAX_INTERVAL_SECONDS = 10.0
MAX_PAYLOAD = 1400
DEFAULT_PAYLOAD = b"MACabre downgrade probe"


@dataclass(frozen=True)
class DowngradeConfig:
    iface: str                        # operator interface, on the segment that should require MACsec
    ethertype: int = 0x0800           # EtherType of the plain frame; 0x88E5 is refused
    payload: bytes = DEFAULT_PAYLOAD  # payload carried in the plain frame
    destination: str = "ff:ff:ff:ff:ff:ff"
    source_mac: str = ""              # Ethernet source; empty = this interface's MAC
    count: int = 3                    # frames to send, 1 to 20
    interval: float = 1.0             # seconds between frames
    dry_run: bool = False             # build frames but do not send them

    def __post_init__(self) -> None:
        if not 0x0600 <= self.ethertype <= 0xFFFF:
            raise ValueError("The EtherType must be between 0x0600 and 0xFFFF.")
        if self.ethertype == ETHERTYPE_MACSEC:
            raise ValueError("EtherType 0x88E5 is MACsec; use the SCI or replay modules for MACsec frames.")
        if not 1 <= len(self.payload) <= MAX_PAYLOAD:
            raise ValueError(f"The payload must be between 1 and {MAX_PAYLOAD} octets.")
        if self.source_mac:
            normalize_unicast_mac(self.source_mac)
        if not 1 <= self.count <= MAX_COUNT:
            raise ValueError(f"The count must be between 1 and {MAX_COUNT}.")
        if not 0 < self.interval <= MAX_INTERVAL_SECONDS:
            raise ValueError(f"The interval must be between 0 and {MAX_INTERVAL_SECONDS:g} seconds.")


@dataclass
class DowngradeStats:
    frames: int = 0
    source_mac: str = ""
    status: str = ""


def build_plain_frame(source_mac: str, destination: str, ethertype: int, payload: bytes) -> Packet:
    """Plain Ethernet II frame with no SecTAG, no key and no integrity value."""
    return Ether(src=normalize_unicast_mac(source_mac), dst=destination, type=ethertype) / Raw(load=payload)


def run_macsec_downgrade(
    config: DowngradeConfig,
    stop_event: threading.Event,
    on_progress: Callable[[DowngradeStats], None],
    run: Runner | None = None,
    send: Callable[..., Any] | None = None,
) -> DowngradeStats:
    """Send `count` plain frames onto the segment, unless `stop_event` is set."""
    run = run or run_command
    send = send or sendp
    mac = normalize_unicast_mac(config.source_mac) if config.source_mac else read_interface_mac(config.iface, run)

    if config.dry_run:
        stats = DowngradeStats(
            source_mac=mac,
            status=f"Dry run: would send {config.count} plain frame(s) with EtherType 0x{config.ethertype:04x}. Nothing sent.",
        )
        on_progress(replace(stats))
        return stats

    stats = DowngradeStats(source_mac=mac)
    while not stop_event.is_set() and stats.frames < config.count:
        send(
            build_plain_frame(mac, config.destination, config.ethertype, config.payload),
            iface=config.iface,
            verbose=False,
        )
        stats.frames += 1
        on_progress(replace(stats))
        stop_event.wait(config.interval)
    stats.status = (
        f"Sent {stats.frames} plain frame(s) with EtherType 0x{config.ethertype:04x}. Check on the other side of the "
        "segment whether the port that should require MACsec forwarded them."
    )
    on_progress(replace(stats))
    return stats
