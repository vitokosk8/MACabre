"""Panel for the MKA audit (passive; sends nothing)."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.mka_audit import MkaAuditConfig, MkaAuditStats, run_mka_audit
from macabre.gui.base_panel import AttackPanel


class MkaAuditPanel(AttackPanel):
    title = "MKA audit"
    description = (
        "Passive audit of MACsec Key Agreement (MKPDU) traffic on this port. Reports a Member Identifier used from two "
        "sources, two Key Server claims for one CAK name, a message number that goes down, and, if you list them, CAK "
        "names you did not expect. It sends nothing and does not need the CAK. The EAPoL type, the MKPDU offsets, the "
        "flags octet and the identifier lengths are not verified against the sources used. SAK distribution is not "
        "audited. Each finding is a lead to confirm on the switches. Use only with authorization."
    )
    default_interval = 1.0
    show_frame_controls = False

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.known_edit = QLineEdit("")
        self.known_edit.setPlaceholderText("Expected CAK names (CKN) in hex, comma separated; empty = do not check")
        form.addRow("Expected CKNs:", self.known_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        self.known_edit.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> MkaAuditConfig:
        del count, interval  # the audit listens until it is stopped
        known = tuple(item.strip() for item in self.known_edit.text().split(",") if item.strip())
        return MkaAuditConfig(iface=iface, known_ckns=known, dry_run=dry_run)

    def _run_attack(
        self,
        config: MkaAuditConfig,
        stop_event: threading.Event,
        on_progress: Callable[[MkaAuditStats], None],
    ) -> MkaAuditStats:
        return run_mka_audit(config, stop_event, on_progress)

    def _format_status(self, stats: MkaAuditStats) -> str:
        if stats.status:
            return stats.status
        return f"MKA frames heard: {stats.frames_seen}"
