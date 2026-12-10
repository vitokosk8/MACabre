"""Panel for the MACsec replay and packet number abuse attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QCheckBox, QComboBox, QFormLayout, QLineEdit

from macabre.attacks.macsec_replay_pn_abuse import (
    PATTERNS,
    PnConfig,
    PnStats,
    run_macsec_pn,
)
from macabre.gui.base_panel import AttackPanel


class MacsecReplayPnAbusePanel(AttackPanel):
    title = "MACsec Replay / PN Abuse"
    description = (
        "Sends IEEE 802.1AE frames from this port with a packet number pattern you choose: the same PN repeated, "
        "PNs that go backwards, or a PN that jumps forward. The payload and integrity value are placeholders and no "
        "key is used, so a receiver discards these frames on its integrity check before it reaches the replay "
        "check. The result shows how the receiver counts and logs them. Record its replay and integrity counters "
        "before and after the run. Use only with authorization."
    )
    default_interval = 1.0

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.pattern_combo = QComboBox()
        self.pattern_combo.addItems(list(PATTERNS))
        self.start_pn_edit = QLineEdit("10")
        self.start_pn_edit.setPlaceholderText("First packet number, 1 to 4294967295")
        self.association_edit = QLineEdit("0")
        self.association_edit.setPlaceholderText("Association number, 0 to 3")
        self.sci_port_edit = QLineEdit("1")
        self.sci_port_edit.setPlaceholderText("SCI port identifier, 0 to 65535")
        self.encrypt_check = QCheckBox("Set the E and C bits")
        self.encrypt_check.setChecked(True)
        form.addRow("Pattern:", self.pattern_combo)
        form.addRow("First packet number:", self.start_pn_edit)
        form.addRow("Association number:", self.association_edit)
        form.addRow("SCI port:", self.sci_port_edit)
        form.addRow("Encryption bits:", self.encrypt_check)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (
            self.pattern_combo,
            self.start_pn_edit,
            self.association_edit,
            self.sci_port_edit,
            self.encrypt_check,
        ):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> PnConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 frames.")
        values = {}
        for label, edit in (
            ("first packet number", self.start_pn_edit),
            ("association number", self.association_edit),
            ("SCI port", self.sci_port_edit),
        ):
            text = edit.text().strip()
            if not text.isdigit():
                raise ValueError(f"The {label} must be a whole number.")
            values[label] = int(text)
        return PnConfig(
            iface=iface,
            pattern=self.pattern_combo.currentText(),
            start_pn=values["first packet number"],
            count=count,
            association=values["association number"],
            sci_port=values["SCI port"],
            encrypt=self.encrypt_check.isChecked(),
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: PnConfig,
        stop_event: threading.Event,
        on_progress: Callable[[PnStats], None],
    ) -> PnStats:
        return run_macsec_pn(config, stop_event, on_progress)

    def _format_status(self, stats: PnStats) -> str:
        return stats.status or f"MACsec frames sent: {stats.frames}"
