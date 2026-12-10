"""Panel for the MACsec SCI spoofing attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QCheckBox, QFormLayout, QLineEdit

from macabre.attacks.macsec_sci_spoofing import (
    SciConfig,
    SciStats,
    run_macsec_sci,
)
from macabre.gui.base_panel import AttackPanel


class MacsecSciSpoofingPanel(AttackPanel):
    title = "MACsec SCI Spoofing"
    description = (
        "Sends IEEE 802.1AE frames from this port that claim the secure channel identifier (SCI) you enter. The "
        "payload and integrity check value are placeholders: no key is used. The probe shows how the receiver "
        "treats an unknown SCI, through its unknown-SCI and integrity counters and its logs. Record those counters "
        "before and after the run. Use only with authorization."
    )
    default_interval = 1.0

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.sci_mac_edit = QLineEdit("")
        self.sci_mac_edit.setPlaceholderText("SCI MAC; empty uses this port's MAC")
        self.sci_port_edit = QLineEdit("1")
        self.sci_port_edit.setPlaceholderText("SCI port identifier, 0 to 65535")
        self.es_check = QCheckBox("Set the end station bit")
        self.encrypt_check = QCheckBox("Set the E and C bits")
        self.encrypt_check.setChecked(True)
        self.association_edit = QLineEdit("0")
        self.association_edit.setPlaceholderText("Association number, 0 to 3")
        self.pn_edit = QLineEdit("1")
        self.pn_edit.setPlaceholderText("First packet number, 1 to 4294967295")
        form.addRow("SCI MAC:", self.sci_mac_edit)
        form.addRow("SCI port:", self.sci_port_edit)
        form.addRow("ES bit:", self.es_check)
        form.addRow("Encryption bits:", self.encrypt_check)
        form.addRow("Association number:", self.association_edit)
        form.addRow("First packet number:", self.pn_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (
            self.sci_mac_edit,
            self.sci_port_edit,
            self.es_check,
            self.encrypt_check,
            self.association_edit,
            self.pn_edit,
        ):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> SciConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 frames.")
        values = {}
        for label, edit in (
            ("SCI port", self.sci_port_edit),
            ("association number", self.association_edit),
            ("first packet number", self.pn_edit),
        ):
            text = edit.text().strip()
            if not text.isdigit():
                raise ValueError(f"The {label} must be a whole number.")
            values[label] = int(text)
        return SciConfig(
            iface=iface,
            sci_mac=self.sci_mac_edit.text().strip(),
            sci_port=values["SCI port"],
            end_station=self.es_check.isChecked(),
            association=values["association number"],
            packet_number=values["first packet number"],
            encrypt=self.encrypt_check.isChecked(),
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: SciConfig,
        stop_event: threading.Event,
        on_progress: Callable[[SciStats], None],
    ) -> SciStats:
        return run_macsec_sci(config, stop_event, on_progress)

    def _format_status(self, stats: SciStats) -> str:
        return stats.status or f"MACsec frames sent: {stats.frames}"
