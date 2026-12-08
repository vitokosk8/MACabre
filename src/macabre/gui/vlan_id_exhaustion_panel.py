"""Panel for the VLAN ID exhaustion attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.vlan_id_exhaustion import (
    MAX_VLANS_PER_RUN,
    VlanIdExhaustionConfig,
    VlanIdExhaustionStats,
    run_vlan_id_exhaustion,
)
from macabre.gui.base_panel import AttackPanel


class VlanIdExhaustionPanel(AttackPanel):
    title = "VLAN ID Exhaustion"
    description = (
        "Sends one ARP probe for each VLAN ID in a run, from an access port, so you can see how many "
        "distinct VLANs the switch creates or learns from that port. Compare the count with the "
        "platform limit. The module does not measure the switch's VLAN count. Use only with authorization."
    )
    default_interval = 0.2
    show_frame_controls = False  # the number of VLAN IDs is set in the Count field below

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.first_edit = QLineEdit("2")
        self.first_edit.setPlaceholderText("First VLAN ID, 1 to 4094")
        self.count_edit = QLineEdit("16")
        self.count_edit.setPlaceholderText(f"Number of VLAN IDs, 1 to {MAX_VLANS_PER_RUN}")
        self.probe_edit = QLineEdit("192.0.2.1")
        form.addRow("First VLAN ID:", self.first_edit)
        form.addRow("VLAN IDs:", self.count_edit)
        form.addRow("Probe IP:", self.probe_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.first_edit, self.count_edit, self.probe_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> VlanIdExhaustionConfig:
        first = self.first_edit.text().strip()
        number = self.count_edit.text().strip()
        if not first.isdigit() or not number.isdigit():
            raise ValueError("First VLAN ID and the number of VLAN IDs must be whole numbers.")
        return VlanIdExhaustionConfig(
            iface=iface,
            first_vlan=int(first),
            count=int(number),
            probe_ip=self.probe_edit.text(),
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: VlanIdExhaustionConfig,
        stop_event: threading.Event,
        on_progress: Callable[[VlanIdExhaustionStats], None],
    ) -> VlanIdExhaustionStats:
        return run_vlan_id_exhaustion(config, stop_event, on_progress)

    def _format_status(self, stats: VlanIdExhaustionStats) -> str:
        if stats.status:
            return stats.status
        return f"Probes sent: {stats.sent}"
