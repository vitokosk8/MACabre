"""Panel for the MACsec key rotation audit (passive; sends nothing)."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.mka_sak_rotation_audit import SakRotationAuditConfig, SakRotationAuditStats, run_sak_rotation_audit
from macabre.gui.base_panel import AttackPanel


class MkaSakRotationAuditPanel(AttackPanel):
    title = "MACsec key rotation audit"
    description = (
        "Passive audit of MKPDU Distributed SAK sets on this port. Reports a SAK sent by a source that does not advertise "
        "the Key Server bit, a Key Number that goes down, and a Key Number that comes back with different wrapped SAK "
        "bytes. It sends nothing, recovers no key and does not need the CAK. The Distributed SAK body order, the "
        "parameter set header and the Basic Parameter Set length are not verified against the sources used. Each finding "
        "is a lead to confirm on the switches. Use only with authorization."
    )
    default_interval = 1.0
    show_frame_controls = False

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.known_edit = QLineEdit("")
        self.known_edit.setPlaceholderText("Expected CAK names (CKN) in hex, comma separated; empty = do not check")
        form.addRow("Expected CKNs:", self.known_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        self.known_edit.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> SakRotationAuditConfig:
        del count, interval  # the audit listens until it is stopped
        known = tuple(item.strip() for item in self.known_edit.text().split(",") if item.strip())
        return SakRotationAuditConfig(iface=iface, known_ckns=known, dry_run=dry_run)

    def _run_attack(
        self,
        config: SakRotationAuditConfig,
        stop_event: threading.Event,
        on_progress: Callable[[SakRotationAuditStats], None],
    ) -> SakRotationAuditStats:
        return run_sak_rotation_audit(config, stop_event, on_progress)

    def _format_status(self, stats: SakRotationAuditStats) -> str:
        if stats.status:
            return stats.status
        return f"MKA frames heard: {stats.frames_seen}"
