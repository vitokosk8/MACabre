"""MACsec replay and packet number abuse: send 802.1AE frames with a chosen packet number pattern.

MACsec (IEEE 802.1AE) protects against replay with the packet number (PN) in the SecTAG. A receiver
keeps the highest PN it has accepted for each secure association and discards frames whose PN is
repeated or too old, within its replay window. The PN is also the input of the encryption and
integrity computation, so a receiver that protects against replay also depends on the PN being
unique for each key.

This module sends MACsec frames from the operator's port with a packet number pattern chosen by the
operator: the same PN repeated, PNs that go backwards, or a PN that jumps forward. The payload and the
16-octet ICV are placeholders and no key is used. A real receiver checks the ICV before it checks the
replay window, so a frame without a valid ICV is discarded for that reason and the PN check is not
reached. The probe therefore shows whether the receiver discards these frames and how it counts them,
not whether its replay window accepts or rejects a valid frame. The effect is seen on the receiver:
its replay and integrity counters, and its logs.

Frame layout: the SecTAG of the SCI module (EtherType 0x88E5, TCI and AN, short length 0, PN of 4
octets, SCI, placeholder payload and ICV). The PN must be between 1 and 4294967295: zero is not a valid
PN in 802.1AE.

Verified from sources: PN is a 4-octet field in the SecTAG and is used to protect against replay
attacks (vendor documentation for 802.1AE SecTAG). Not verified against the standard text: the exact
replay window size and the receiver's order of checks; the jump step is a module choice.

Intended only for networks you own or are explicitly authorized to test.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

from scapy.all import sendp

from macabre.attacks.common import Runner, normalize_unicast_mac, read_interface_mac, run_command
from macabre.attacks.macsec_sci_spoofing import build_sci_frame

MAX_PN = 0xFFFFFFFF
MAX_COUNT = 20
MAX_INTERVAL_SECONDS = 10.0
JUMP_STEP = 1_000_000  # module choice: how far the jump pattern moves the PN forward
PATTERNS = ("repeat", "rewind", "jump")


@dataclass(frozen=True)
class PnConfig:
    iface: str                        # operator interface, on the MACsec segment under test
    pattern: str = "repeat"           # "repeat", "rewind" or "jump"
    start_pn: int = 1                 # first packet number, 1 to 2^32 - 1
    count: int = 3                    # frames to send, 1 to 20
    association: int = 0              # association number, 0 to 3
    sci_port: int = 1                 # SCI port identifier, 0 to 65535
    encrypt: bool = True              # set the E and C bits
    destination: str = "ff:ff:ff:ff:ff:ff"
    source_mac: str = ""              # Ethernet source and SCI MAC; empty = this interface's MAC
    interval: float = 1.0             # seconds between frames
    dry_run: bool = False             # build frames but do not send them

    def __post_init__(self) -> None:
        if self.pattern not in PATTERNS:
            raise ValueError("The pattern must be repeat, rewind or jump.")
        if not 1 <= self.count <= MAX_COUNT:
            raise ValueError(f"The count must be between 1 and {MAX_COUNT}.")
        if not 0 <= self.association <= 3:
            raise ValueError("The association number must be between 0 and 3.")
        if not 0 <= self.sci_port <= 0xFFFF:
            raise ValueError("The SCI port identifier must be between 0 and 65535.")
        if self.source_mac:
            normalize_unicast_mac(self.source_mac)
        if not 0 < self.interval <= MAX_INTERVAL_SECONDS:
            raise ValueError(f"The interval must be between 0 and {MAX_INTERVAL_SECONDS:g} seconds.")
        pn_sequence(self.pattern, self.start_pn, self.count)  # raises if the sequence leaves 1..2^32-1


@dataclass
class PnStats:
    frames: int = 0
    source_mac: str = ""
    status: str = ""


def pn_sequence(pattern: str, start: int, count: int) -> list[int]:
    """Packet numbers for `count` frames. Every value must stay between 1 and 2^32 - 1."""
    if pattern == "repeat":
        values = [start] * count
    elif pattern == "rewind":
        values = [start - i for i in range(count)]
    elif pattern == "jump":
        values = [start + i * JUMP_STEP for i in range(count)]
    else:
        raise ValueError("The pattern must be repeat, rewind or jump.")
    if any(not 1 <= value <= MAX_PN for value in values):
        raise ValueError("The packet numbers for this pattern would leave the range 1 to 4294967295.")
    return values


def run_macsec_pn(
    config: PnConfig,
    stop_event: threading.Event,
    on_progress: Callable[[PnStats], None],
    run: Runner | None = None,
    send: Callable[..., Any] | None = None,
) -> PnStats:
    """Send the frames of the chosen PN pattern, unless `stop_event` is set."""
    run = run or run_command
    send = send or sendp
    mac = normalize_unicast_mac(config.source_mac) if config.source_mac else read_interface_mac(config.iface, run)
    pns = pn_sequence(config.pattern, config.start_pn, config.count)
    shown = ", ".join(str(value) for value in pns)

    if config.dry_run:
        stats = PnStats(
            source_mac=mac,
            status=f"Dry run: would send {config.count} MACsec frame(s) with packet numbers {shown}. Nothing sent.",
        )
        on_progress(replace(stats))
        return stats

    stats = PnStats(source_mac=mac)
    for value in pns:
        if stop_event.is_set():
            break
        send(
            build_sci_frame(mac, config.destination, mac, config.sci_port, False,
                            config.association, value, config.encrypt),
            iface=config.iface,
            verbose=False,
        )
        stats.frames += 1
        on_progress(replace(stats))
        stop_event.wait(config.interval)
    stats.status = (
        f"Sent {stats.frames} MACsec frame(s) with packet numbers {shown} (pattern {config.pattern}). "
        "Check the receiver's replay and integrity counters and its logs."
    )
    on_progress(replace(stats))
    return stats
