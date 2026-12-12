"""Panel for the 802.1AS gPTP manipulation audit (passive; sends nothing)."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.gptp_802_1as_audit import GptpAuditConfig, GptpAuditStats, run_gptp_audit
from macabre.gui.base_panel import AttackPanel


class Gptp8021AsAuditPanel(AttackPanel):
    title = "802.1AS gPTP Manipulation"
    description = (
        "Passive audit of gPTP (IEEE 802.1AS) traffic on this port. Reports competing Sync sources, Follow_Up messages "
        "with no matching Sync, peer-delay responses from ports not on your list, and rate offsets beyond your limit. "
        "It sends nothing. The Pdelay message numbers, the TLV layout and the rate-offset scale are not verified against "
        "the sources used. Each finding is a lead to confirm on the device. Use only with authorization."
    )
    default_interval = 1.0
    show_frame_controls = False

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.known_edit = QLineEdit("")
        self.known_edit.setPlaceholderText("Known peer source port IDs, comma separated; empty = do not check")
        self.rate_edit = QLineEdit("100")
        self.rate_edit.setPlaceholderText("Maximum rate offset, ppm")
        form.addRow("Known peers:", self.known_edit)
        form.addRow("Max rate offset (ppm):", self.rate_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        self.known_edit.setEnabled(enabled)
        self.rate_edit.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> GptpAuditConfig:
        del count, interval  # the audit listens until it is stopped
        try:
            max_rate = float(self.rate_edit.text().strip())
        except ValueError as exc:
            raise ValueError("The maximum rate offset must be a number, such as 100.") from exc
        known = tuple(item.strip() for item in self.known_edit.text().split(",") if item.strip())
        return GptpAuditConfig(iface=iface, known_sources=known, max_rate_ppm=max_rate, dry_run=dry_run)

    def _run_attack(
        self,
        config: GptpAuditConfig,
        stop_event: threading.Event,
        on_progress: Callable[[GptpAuditStats], None],
    ) -> GptpAuditStats:
        return run_gptp_audit(config, stop_event, on_progress)

    def _format_status(self, stats: GptpAuditStats) -> str:
        if stats.status:
            return stats.status
        return f"gPTP frames heard: {stats.frames_seen}"
