"""Panel for the G.8032 ERPS control spoofing attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QCheckBox, QFormLayout, QLineEdit

from macabre.attacks.g8032_erps_control_spoofing import (
    RapsConfig,
    RapsStats,
    run_g8032_raps,
)
from macabre.gui.base_panel import AttackPanel


class G8032ErpsControlSpoofingPanel(AttackPanel):
    title = "G.8032 ERPS Control Spoofing"
    description = (
        "Sends R-APS messages from this port for the ring ID you choose: signal fail (SF) or no request (NR), "
        "optionally with the RB flag, claiming the node ID you enter. Ring nodes that accept them may unblock "
        "protected ports or move the block. Record each node's protection state, blocked ports and FDB flush "
        "logs after the run. The bit positions of the request and RB flag are not verified against the standard. "
        "Use only with authorization."
    )
    default_interval = 1.0

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.ring_id_edit = QLineEdit("1")
        self.ring_id_edit.setPlaceholderText("Ring ID, 1 to 239")
        self.request_edit = QLineEdit("SF")
        self.request_edit.setPlaceholderText("Request: SF or NR")
        self.rb_check = QCheckBox("Set the RB flag (only with NR)")
        self.node_id_edit = QLineEdit("")
        self.node_id_edit.setPlaceholderText("Node ID MAC; empty uses this port's MAC")
        self.md_level_edit = QLineEdit("7")
        self.md_level_edit.setPlaceholderText("MEL, 0 to 7")
        form.addRow("Ring ID:", self.ring_id_edit)
        form.addRow("Request:", self.request_edit)
        form.addRow("RB flag:", self.rb_check)
        form.addRow("Node ID:", self.node_id_edit)
        form.addRow("MEL:", self.md_level_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.ring_id_edit, self.request_edit, self.rb_check, self.node_id_edit, self.md_level_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> RapsConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 messages.")
        values = {}
        for label, edit in (("ring ID", self.ring_id_edit), ("MEL", self.md_level_edit)):
            text = edit.text().strip()
            if not text.isdigit():
                raise ValueError(f"The {label} must be a whole number.")
            values[label] = int(text)
        return RapsConfig(
            iface=iface,
            ring_id=values["ring ID"],
            request=self.request_edit.text().strip().upper(),
            rb=self.rb_check.isChecked(),
            node_id=self.node_id_edit.text().strip(),
            md_level=values["MEL"],
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: RapsConfig,
        stop_event: threading.Event,
        on_progress: Callable[[RapsStats], None],
    ) -> RapsStats:
        return run_g8032_raps(config, stop_event, on_progress)

    def _format_status(self, stats: RapsStats) -> str:
        return stats.status or f"R-APS messages sent: {stats.frames}"
