"""ARP inspection evasion: send ARP variants that Dynamic ARP Inspection may treat differently.

Dynamic ARP Inspection (DAI) checks ARP packets on untrusted ports against the DHCP snooping
binding table or static bindings. Its rules have edges: whether the Ethernet source must match
the ARP sender hardware address, whether unbound addresses are dropped, whether replies are
checked as well as requests, and which VLAN a tagged ARP is checked in.

This module sends one ARP packet per variant the operator chooses, from the operator's port:

  request       a consistent ARP request, the control case
  reply         a consistent unsolicited ARP reply, to check that replies are inspected
  mac-mismatch the Ethernet source differs from the ARP sender hardware address
  unbound-ip    the ARP sender IP is an address that is not in the binding table
  tagged        the ARP is carried in an 802.1Q tag for another VLAN

Each variant is a test case. The audit records which variants pass the switch under test; the
module does not decide whether a variant is a finding.

Intended only for networks you own or are explicitly authorized to test.
"""

from __future__ import annotations

import ipaddress
import threading
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

from scapy.all import ARP, Dot1Q, Ether, sendp
from scapy.packet import Packet

from macabre.attacks.common import normalize_unicast_mac

VARIANTS = ("request", "reply", "mac-mismatch", "unbound-ip", "tagged")
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_ARP = 0x0806
BROADCAST = "ff:ff:ff:ff:ff:ff"
MAX_FRAMES_PER_VARIANT = 10
MIN_INTERVAL = 0.1   # seconds


@dataclass(frozen=True)
class ArpInspectionEvasionConfig:
    iface: str                          # attacker interface, on the segment under test
    sender_mac: str                     # bound MAC of the attacker's port (required)
    sender_ip: str                      # bound IP of the attacker's port (required)
    target_ip: str                      # the address the ARP asks about or announces (required)
    decoy_mac: str = "02:00:00:00:00:ee"  # MAC written in the ARP body for mac-mismatch
    unbound_ip: str = "10.0.0.200"      # an address with no binding, for unbound-ip
    vlan_id: int = 100                  # VLAN in the 802.1Q tag, for tagged
    variants: tuple[str, ...] = VARIANTS
    frames_per_variant: int = 1         # frames sent for each variant
    interval: float = 0.5               # seconds between frames
    dry_run: bool = False               # build frames but do not send them

    def __post_init__(self) -> None:
        normalize_unicast_mac(self.sender_mac)
        normalize_unicast_mac(self.decoy_mac)
        for name, value in (("Sender IP", self.sender_ip), ("Target IP", self.target_ip),
                            ("Unbound IP", self.unbound_ip)):
            try:
                ipaddress.IPv4Address(value)
            except ValueError as exc:
                raise ValueError(f"{name} must be an IPv4 address.") from exc
        if not self.variants:
            raise ValueError("Choose at least one variant.")
        unknown = [name for name in self.variants if name not in VARIANTS]
        if unknown:
            raise ValueError(f"Unknown variant: {', '.join(unknown)}.")
        if not 1 <= self.vlan_id <= 4094:
            raise ValueError("VLAN ID must be between 1 and 4094.")
        if not 1 <= self.frames_per_variant <= MAX_FRAMES_PER_VARIANT:
            raise ValueError(f"Frames per variant must be between 1 and {MAX_FRAMES_PER_VARIANT}.")
        if self.interval < MIN_INTERVAL:
            raise ValueError(f"Interval must be at least {MIN_INTERVAL} s.")


@dataclass
class ArpInspectionEvasionStats:
    sent: dict[str, int] = field(default_factory=dict)
    status: str = ""


def build_variant(config: ArpInspectionEvasionConfig, variant: str) -> Packet:
    """One ARP frame for `variant`. Raises ValueError for an unknown variant."""
    sender_mac = normalize_unicast_mac(config.sender_mac)
    if variant == "request":
        return Ether(src=sender_mac, dst=BROADCAST) / ARP(
            op=1, hwsrc=sender_mac, psrc=config.sender_ip, hwdst="00:00:00:00:00:00", pdst=config.target_ip)
    if variant == "reply":
        return Ether(src=sender_mac, dst=BROADCAST) / ARP(
            op=2, hwsrc=sender_mac, psrc=config.sender_ip, hwdst=BROADCAST, pdst=config.target_ip)
    if variant == "mac-mismatch":
        return Ether(src=sender_mac, dst=BROADCAST) / ARP(
            op=1, hwsrc=normalize_unicast_mac(config.decoy_mac), psrc=config.sender_ip,
            hwdst="00:00:00:00:00:00", pdst=config.target_ip)
    if variant == "unbound-ip":
        return Ether(src=sender_mac, dst=BROADCAST) / ARP(
            op=1, hwsrc=sender_mac, psrc=config.unbound_ip, hwdst="00:00:00:00:00:00", pdst=config.target_ip)
    if variant == "tagged":
        return (
            Ether(src=sender_mac, dst=BROADCAST, type=ETHERTYPE_VLAN)
            / Dot1Q(vlan=config.vlan_id, type=ETHERTYPE_ARP)
            / ARP(op=1, hwsrc=sender_mac, psrc=config.sender_ip, hwdst="00:00:00:00:00:00", pdst=config.target_ip)
        )
    raise ValueError(f"Unknown variant: {variant}.")


def run_arp_inspection_evasion(
    config: ArpInspectionEvasionConfig,
    stop_event: threading.Event,
    on_progress: Callable[[ArpInspectionEvasionStats], None],
    send: Callable[..., Any] | None = None,
) -> ArpInspectionEvasionStats:
    """Send each chosen variant `frames_per_variant` times, in the order given, one frame every `interval` seconds."""
    send = send or sendp

    if config.dry_run:
        stats = ArpInspectionEvasionStats(
            status=(
                f"Dry run: would send {config.frames_per_variant} frame(s) for each of: "
                f"{', '.join(config.variants)}. Nothing sent."
            ),
        )
        on_progress(replace(stats))
        return stats

    stats = ArpInspectionEvasionStats(sent={variant: 0 for variant in config.variants})
    for variant in config.variants:
        frame = build_variant(config, variant)
        for _ in range(config.frames_per_variant):
            if stop_event.is_set():
                return stats
            send(frame, iface=config.iface, verbose=False)
            stats.sent[variant] += 1
            on_progress(replace(stats, sent=dict(stats.sent)))
            if stop_event.wait(config.interval):
                return stats
    return stats
