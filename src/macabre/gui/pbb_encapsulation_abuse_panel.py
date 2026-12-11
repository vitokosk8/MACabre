"""Panel for the PBB encapsulation abuse attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QCheckBox, QFormLayout, QLineEdit

from macabre.attacks.pbb_encapsulation_abuse import (
    PbbConfig,
    PbbStats,
    run_pbb_encapsulation,
)
from macabre.gui.base_panel import AttackPanel


class PbbEncapsulationAbusePanel(AttackPanel):
    title = "802.1ah PBB Encapsulation Abuse"
    description = (
        "Sends IEEE 802.1ah (MAC-in-MAC) frames from this port with the backbone VLAN ID, the service instance "
        "identifier (I-SID) and the I-TAG flags you enter. The frames carry no key, and the probe does not check "
        "whether an edge accepts or maps the I-SID. Check on the far side whether the frame reached the service "
        "the I-SID names, and whether it reached a port outside that service. Use only with authorization."
    )
    default_interval = 1.0

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.b_vid_edit = QLineEdit("100")
        self.b_vid_edit.setPlaceholderText("Backbone VLAN ID, 0 to 4095")
        self.i_sid_edit = QLineEdit("1000")
        self.i_sid_edit.setPlaceholderText("I-SID, 0 to 16777215")
        self.i_pcp_edit = QLineEdit("0")
        self.i_pcp_edit.setPlaceholderText("I-PCP, 0 to 7")
        self.i_dei_check = QCheckBox("Set the I-DEI bit")
        self.uca_check = QCheckBox("Set the UCA bit")
        self.payload_edit = QLineEdit("MACabre PBB probe")
        self.payload_edit.setPlaceholderText("Payload, 1 to 1400 characters")
        form.addRow("Backbone VLAN ID:", self.b_vid_edit)
        form.addRow("I-SID:", self.i_sid_edit)
        form.addRow("I-PCP:", self.i_pcp_edit)
        form.addRow("I-DEI:", self.i_dei_check)
        form.addRow("UCA:", self.uca_check)
        form.addRow("Payload:", self.payload_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (
            self.b_vid_edit,
            self.i_sid_edit,
            self.i_pcp_edit,
            self.i_dei_check,
            self.uca_check,
            self.payload_edit,
        ):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> PbbConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 frames.")
        values = {}
        for label, edit in (
            ("backbone VLAN ID", self.b_vid_edit),
            ("I-SID", self.i_sid_edit),
            ("I-PCP", self.i_pcp_edit),
        ):
            text = edit.text().strip()
            if not text.isdigit():
                raise ValueError(f"The {label} must be a whole number.")
            values[label] = int(text)
        return PbbConfig(
            iface=iface,
            b_vid=values["backbone VLAN ID"],
            i_sid=values["I-SID"],
            i_pcp=values["I-PCP"],
            i_dei=self.i_dei_check.isChecked(),
            uca=self.uca_check.isChecked(),
            payload=self.payload_edit.text().encode("utf-8"),
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: PbbConfig,
        stop_event: threading.Event,
        on_progress: Callable[[PbbStats], None],
    ) -> PbbStats:
        return run_pbb_encapsulation(config, stop_event, on_progress)

    def _format_status(self, stats: PbbStats) -> str:
        return stats.status or f"PBB frames sent: {stats.frames}"
