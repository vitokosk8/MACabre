"""VLAN translation abuse: send probes tagged with each source VLAN the operator chooses.

Some switches translate one VLAN ID into another at an edge, for example between an access
VLAN and a provider VLAN. A rule that maps two VLANs onto the same ID, or maps an unused ID,
merges traffic that should stay apart.

This module sends one ARP probe per source VLAN from the operator's port. Each probe carries
an 802.1Q tag with the source VLAN and a probe address, so that the operator can see on the
far side which VLAN each probe leaves in and whether the translation changed it. The module
does not read the switch's translation table and does not decide whether a mapping is wrong:
the audit compares the table with what it observes.

Intended only for networks you own or are explicitly authorized to test.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

from scapy.all import ARP, Dot1Q, Ether, sendp
from scapy.packet import Packet

from macabre.attacks.arp_spoofing import parse_ipv4
from macabre.attacks.common import BROADCAST_MAC, Runner, normalize_unicast_mac, read_interface_mac, run_command

ARP_REQUEST = 1
ZERO_IP = "0.0.0.0"
ZERO_MAC = "00:00:00:00:00:00"
MAX_SOURCE_VLANS = 16
MAX_FRAMES_PER_VLAN = 10
MIN_INTERVAL = 0.1  # seconds


@dataclass(frozen=True)
class VlanTranslationAbuseConfig:
    iface: str                          # attacker interface, on the port under test
    source_vlans: tuple[int, ...]       # VLAN IDs to tag the probes with, one group of probes each
    probe_ip: str = "192.0.2.1"         # address in the probe ARP request (documentation range)
    frames_per_vlan: int = 1            # probes sent for each source VLAN
    interval: float = 0.5               # seconds between probes
    dry_run: bool = False               # build probes but do not send them

    def __post_init__(self) -> None:
        if not self.source_vlans:
            raise ValueError("Give at least one source VLAN.")
        if len(self.source_vlans) > MAX_SOURCE_VLANS:
            raise ValueError(f"At most {MAX_SOURCE_VLANS} source VLANs per run.")
        for vlan in self.source_vlans:
            if not 1 <= vlan <= 4094:
                raise ValueError("Each VLAN must be between 1 and 4094.")
        if len(set(self.source_vlans)) != len(self.source_vlans):
            raise ValueError("Each source VLAN may appear only once.")
        if not 1 <= self.frames_per_vlan <= MAX_FRAMES_PER_VLAN:
            raise ValueError(f"Frames per VLAN must be between 1 and {MAX_FRAMES_PER_VLAN}.")
        if self.interval < MIN_INTERVAL:
            raise ValueError(f"Interval must be at least {MIN_INTERVAL} s.")
        parse_ipv4(self.probe_ip, "probe IP")


@dataclass
class VlanTranslationAbuseStats:
    sender_mac: str = ""
    sent: dict[int, int] = field(default_factory=dict)
    status: str = ""


def build_probe(sender_mac: str, vlan: int, probe_ip: str) -> Packet:
    """ARP request probe tagged with `vlan`, from `sender_mac`."""
    mac = normalize_unicast_mac(sender_mac)
    return (
        Ether(src=mac, dst=BROADCAST_MAC)
        / Dot1Q(vlan=vlan)
        / ARP(op=ARP_REQUEST, hwsrc=mac, psrc=ZERO_IP, hwdst=ZERO_MAC, pdst=probe_ip)
    )


def run_vlan_translation_abuse(
    config: VlanTranslationAbuseConfig,
    stop_event: threading.Event,
    on_progress: Callable[[VlanTranslationAbuseStats], None],
    run: Runner | None = None,
    send: Callable[..., Any] | None = None,
) -> VlanTranslationAbuseStats:
    """Send `frames_per_vlan` probes for each source VLAN, in the order given, until done or stopped."""
    run = run or run_command
    send = send or sendp

    if config.dry_run:
        stats = VlanTranslationAbuseStats(
            status=(
                f"Dry run: would send {config.frames_per_vlan} probe(s) for each VLAN: "
                f"{', '.join(str(v) for v in config.source_vlans)}. Nothing sent."
            ),
        )
        on_progress(replace(stats))
        return stats

    sender_mac = read_interface_mac(config.iface, run)
    stats = VlanTranslationAbuseStats(sender_mac=sender_mac, sent={vlan: 0 for vlan in config.source_vlans})
    for vlan in config.source_vlans:
        probe = build_probe(sender_mac, vlan, config.probe_ip)
        for _ in range(config.frames_per_vlan):
            if stop_event.is_set():
                return stats
            send(probe, iface=config.iface, verbose=False)
            stats.sent[vlan] += 1
            on_progress(replace(stats, sent=dict(stats.sent)))
            if stop_event.wait(config.interval):
                return stats
    return stats
