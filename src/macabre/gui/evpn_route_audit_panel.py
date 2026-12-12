"""Panel for the EVPN MAC/IP advertisement audit (offline; reads a capture file, sends nothing)."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.evpn_route_audit import EvpnAuditConfig, EvpnAuditStats, run_evpn_audit
from macabre.gui.base_panel import AttackPanel


class EvpnRouteAuditPanel(AttackPanel):
    title = "EVPN route audit"
    description = (
        "Offline audit of BGP EVPN MAC/IP advertisement routes in a capture file (pcap) of BGP sessions on port 179. "
        "Reports a MAC advertised by two originators without a higher MAC Mobility sequence, a sequence that goes down "
        "for one originator, and, if you list them, originators you did not expect. The file is read; the interface "
        "is not used and nothing is sent. The path attribute codes, the EVPN AFI and SAFI, the sequence offset and the "
        "sticky bit are not verified against the sources used. Each finding is a lead to confirm on the PEs. Use only "
        "with authorization."
    )
    default_interval = 1.0
    show_frame_controls = False

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.pcap_edit = QLineEdit("")
        self.pcap_edit.setPlaceholderText("Path to the BGP capture file (pcap)")
        self.known_edit = QLineEdit("")
        self.known_edit.setPlaceholderText("Expected PE next-hop addresses, comma separated; empty = do not check")
        form.addRow("Capture file:", self.pcap_edit)
        form.addRow("Expected PEs:", self.known_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        self.pcap_edit.setEnabled(enabled)
        self.known_edit.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> EvpnAuditConfig:
        del iface, count, interval  # the file is read in one pass; no interface is used
        path = self.pcap_edit.text().strip()
        if not path:
            raise ValueError("Set the path to the BGP capture file (pcap).")
        known = tuple(item.strip() for item in self.known_edit.text().split(",") if item.strip())
        return EvpnAuditConfig(pcap_path=path, known_originators=known, dry_run=dry_run)

    def _run_attack(
        self,
        config: EvpnAuditConfig,
        stop_event: threading.Event,
        on_progress: Callable[[EvpnAuditStats], None],
    ) -> EvpnAuditStats:
        return run_evpn_audit(config, stop_event, on_progress)

    def _format_status(self, stats: EvpnAuditStats) -> str:
        if stats.status:
            return stats.status
        return f"EVPN routes read: {stats.routes_seen}"
