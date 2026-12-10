"""Panel for the UDLD spoofing attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.udld_spoofing import (
    UdldFlushConfig,
    UdldFlushStats,
    run_udld_flush,
)
from macabre.gui.base_panel import AttackPanel


class UdldSpoofingPanel(AttackPanel):
    title = "UDLD Spoofing"
    description = (
        "Sends UDLD Flush messages from this port that claim the Device-ID and Port-ID you enter, usually the "
        "neighbour's. A switch running UDLD in aggressive mode may report the link as unidirectional and shut the "
        "port down. Probe and Echo messages are not sent. Record the UDLD state and port status on the switch after "
        "the run. Use only with authorization."
    )
    default_interval = 1.0

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.device_edit = QLineEdit()
        self.device_edit.setPlaceholderText("Device-ID to claim, usually the neighbour's, 1 to 64 characters")
        self.port_edit = QLineEdit()
        self.port_edit.setPlaceholderText("Port-ID to claim, for example Gi1/0/24")
        self.message_interval_edit = QLineEdit("15")
        self.message_interval_edit.setPlaceholderText("Message interval in seconds, 1 to 255")
        form.addRow("Device-ID:", self.device_edit)
        form.addRow("Port-ID:", self.port_edit)
        form.addRow("Message interval:", self.message_interval_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.device_edit, self.port_edit, self.message_interval_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> UdldFlushConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 messages.")
        raw_interval = self.message_interval_edit.text().strip()
        if not raw_interval.isdigit():
            raise ValueError("The message interval must be a whole number of seconds.")
        return UdldFlushConfig(
            iface=iface,
            device_id=self.device_edit.text(),
            port_id=self.port_edit.text(),
            message_interval=int(raw_interval),
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: UdldFlushConfig,
        stop_event: threading.Event,
        on_progress: Callable[[UdldFlushStats], None],
    ) -> UdldFlushStats:
        return run_udld_flush(config, stop_event, on_progress)

    def _format_status(self, stats: UdldFlushStats) -> str:
        return stats.status or f"Flush messages sent: {stats.frames}"
