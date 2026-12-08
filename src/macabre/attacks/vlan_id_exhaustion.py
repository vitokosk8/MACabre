"""VLAN ID exhaustion: send probes tagged with a run of VLAN IDs from one access port.

Switches have finite VLAN resources: VLAN IDs, VLAN database entries and per-VLAN state. A
switch that creates VLANs from what it hears on a port, for example through dynamic VLAN
registration, can be driven to create many of them.

This module sends one ARP probe for each VLAN ID in a run, starting at `first_vlan`, from the
operator's port. Each probe carries an 802.1Q tag with its VLAN ID, so the far side can count
the distinct IDs that arrive. The module does not measure the switch's VLAN count or decide
whether the number is a finding: the audit compares what the switch creates with its platform
limit.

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
MAX_VLAN = 4094
MAX_VLANS_PER_RUN = 256
MIN_INTERVAL = 0.05  # seconds


@dataclass(frozen=True)
class VlanIdExhaustionConfig:
    iface: str                    # attacker interface, on the access port under test
    first_vlan: int = 2           # first VLAN ID in the run
    count: int = 16               # number of consecutive VLAN IDs to probe
    probe_ip: str = "192.0.2.1"   # address in the probe ARP request (documentation range)
    interval: float = 0.2         # seconds between probes
    dry_run: bool = False         # build probes but do not send them

    def __post_init__(self) -> None:
        if not 1 <= self.first_vlan <= MAX_VLAN:
            raise ValueError(f"The first VLAN must be between 1 and {MAX_VLAN}.")
        if not 1 <= self.count <= MAX_VLANS_PER_RUN:
            raise ValueError(f"The count must be between 1 and {MAX_VLANS_PER_RUN}.")
        if self.first_vlan + self.count - 1 > MAX_VLAN:
            raise ValueError(f"The run goes past VLAN {MAX_VLAN}. Lower the first VLAN or the count.")
        if self.interval < MIN_INTERVAL:
            raise ValueError(f"Interval must be at least {MIN_INTERVAL} s.")
        parse_ipv4(self.probe_ip, "probe IP")

    @property
    def vlans(self) -> tuple[int, ...]:
        return tuple(range(self.first_vlan, self.first_vlan + self.count))


@dataclass
class VlanIdExhaustionStats:
    sender_mac: str = ""
    sent: int = 0
    status: str = ""


def build_probe(sender_mac: str, vlan: int, probe_ip: str) -> Packet:
    """ARP request probe tagged with `vlan`, from `sender_mac`."""
    mac = normalize_unicast_mac(sender_mac)
    return (
        Ether(src=mac, dst=BROADCAST_MAC)
        / Dot1Q(vlan=vlan)
        / ARP(op=ARP_REQUEST, hwsrc=mac, psrc=ZERO_IP, hwdst=ZERO_MAC, pdst=probe_ip)
    )


def run_vlan_id_exhaustion(
    config: VlanIdExhaustionConfig,
    stop_event: threading.Event,
    on_progress: Callable[[VlanIdExhaustionStats], None],
    run: Runner | None = None,
    send: Callable[..., Any] | None = None,
) -> VlanIdExhaustionStats:
    """Send one probe per VLAN ID in the run, in order, until done or stopped."""
    run = run or run_command
    send = send or sendp

    if config.dry_run:
        stats = VlanIdExhaustionStats(
            status=(
                f"Dry run: would send {config.count} probe(s), one for each VLAN "
                f"{config.first_vlan} to {config.first_vlan + config.count - 1}. Nothing sent."
            ),
        )
        on_progress(replace(stats))
        return stats

    sender_mac = read_interface_mac(config.iface, run)
    stats = VlanIdExhaustionStats(sender_mac=sender_mac)
    for vlan in config.vlans:
        if stop_event.is_set():
            return stats
        send(build_probe(sender_mac, vlan, config.probe_ip), iface=config.iface, verbose=False)
        stats.sent += 1
        on_progress(replace(stats))
        if stop_event.wait(config.interval):
            return stats
    return stats
