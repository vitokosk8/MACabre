"""Panel for the PAgP spoofing attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.pagp_spoofing import (
    PagpSpoofConfig,
    PagpSpoofStats,
    run_pagp_spoofing,
)
from macabre.gui.base_panel import AttackPanel


class PagpSpoofingPanel(AttackPanel):
    title = "PAgP Spoofing"
    description = (
        "Sends PAgP info PDUs from this port that present the device and port you enter as the sender, so the switch "
        "may treat this port as a member of a channel with that identity. The module forms no channel and sends no "
        "flush PDUs. Record the switch's EtherChannel state and group membership after the run. Use only with "
        "authorization."
    )
    default_interval = 1.0

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.device_edit = QLineEdit()
        self.device_edit.setPlaceholderText("Device ID to present, MAC: 02:00:00:00:00:d1")
        self.port_edit = QLineEdit("10")
        self.port_edit.setPlaceholderText("Port ifindex to present, 32-bit number")
        self.group_edit = QLineEdit("20")
        self.group_edit.setPlaceholderText("Group ifindex to present, 32-bit number")
        self.flags_edit = QLineEdit("6")
        self.flags_edit.setPlaceholderText("Flags, 0 to 7: 2 = auto mode, 4 = consistent state")
        form.addRow("Device ID:", self.device_edit)
        form.addRow("Port ifindex:", self.port_edit)
        form.addRow("Group ifindex:", self.group_edit)
        form.addRow("Flags:", self.flags_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.device_edit, self.port_edit, self.group_edit, self.flags_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> PagpSpoofConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 PDUs.")
        numbers = {}
        for label, edit in (("Port ifindex", self.port_edit), ("Group ifindex", self.group_edit), ("Flags", self.flags_edit)):
            text = edit.text().strip()
            if not text.isdigit():
                raise ValueError(f"{label} must be a whole number.")
            numbers[label] = int(text)
        return PagpSpoofConfig(
            iface=iface,
            impersonated_mac=self.device_edit.text(),
            impersonated_ifindex=numbers["Port ifindex"],
            group_ifindex=numbers["Group ifindex"],
            flags=numbers["Flags"],
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: PagpSpoofConfig,
        stop_event: threading.Event,
        on_progress: Callable[[PagpSpoofStats], None],
    ) -> PagpSpoofStats:
        return run_pagp_spoofing(config, stop_event, on_progress)

    def _format_status(self, stats: PagpSpoofStats) -> str:
        return stats.status or f"PDUs sent: {stats.frames}"
