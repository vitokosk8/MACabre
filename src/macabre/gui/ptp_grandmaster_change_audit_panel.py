"""Panel for the PTP grandmaster change audit (passive; sends nothing)."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.ptp_grandmaster_change_audit import (
    GrandmasterAuditConfig,
    GrandmasterAuditStats,
    run_grandmaster_audit,
)
from macabre.gui.base_panel import AttackPanel


class PtpGrandmasterChangeAuditPanel(AttackPanel):
    title = "PTP Grandmaster Change Audit"
    description = (
        "Passive audit of PTP Announce messages on this port. Reports a clock that advertises a better quality than the "
        "current grandmaster, a quality tie broken by identity, and, if you list them, clocks you did not expect. It "
        "sends nothing. The Announce message type value, the reserved octet and the identity length are not verified "
        "against the sources used. Each finding is a lead to confirm on the devices. Use only with authorization."
    )
    default_interval = 1.0
    show_frame_controls = False

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.known_edit = QLineEdit("")
        self.known_edit.setPlaceholderText("Expected grandmaster identities, comma separated; empty = do not check")
        form.addRow("Expected grandmasters:", self.known_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        self.known_edit.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> GrandmasterAuditConfig:
        del count, interval  # the audit listens until it is stopped
        known = tuple(item.strip() for item in self.known_edit.text().split(",") if item.strip())
        return GrandmasterAuditConfig(iface=iface, known_grandmasters=known, dry_run=dry_run)

    def _run_attack(
        self,
        config: GrandmasterAuditConfig,
        stop_event: threading.Event,
        on_progress: Callable[[GrandmasterAuditStats], None],
    ) -> GrandmasterAuditStats:
        return run_grandmaster_audit(config, stop_event, on_progress)

    def _format_status(self, stats: GrandmasterAuditStats) -> str:
        if stats.status:
            return stats.status
        return f"Announce frames heard: {stats.frames_seen}"
