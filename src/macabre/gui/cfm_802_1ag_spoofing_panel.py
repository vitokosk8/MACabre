"""Panel for the CFM / 802.1ag spoofing attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QCheckBox, QFormLayout, QLineEdit

from macabre.attacks.cfm_802_1ag_spoofing import (
    CfmCcmConfig,
    CfmCcmStats,
    run_cfm_ccm,
)
from macabre.gui.base_panel import AttackPanel


class Cfm8021agSpoofingPanel(AttackPanel):
    title = "CFM / 802.1ag Spoofing"
    description = (
        "Sends Continuity Check Messages from this port that claim the MEP ID and maintenance association name you "
        "enter, at the MD level you choose. A MEP that receives them may report a mismerge, an unexpected MEP or a "
        "remote defect, depending on its configuration. Record the MEPs' CCM databases and fault logs after the run. "
        "Use only with authorization."
    )
    default_interval = 1.0

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.md_level_edit = QLineEdit("5")
        self.md_level_edit.setPlaceholderText("MD level, 0 to 7")
        self.mep_id_edit = QLineEdit("12")
        self.mep_id_edit.setPlaceholderText("MEP ID to claim, 1 to 8191")
        self.maid_edit = QLineEdit("md-lab")
        self.maid_edit.setPlaceholderText("Maintenance association name, 1 to 46 characters")
        self.rdi_check = QCheckBox("Set the remote defect indication flag")
        self.period_edit = QLineEdit("4")
        self.period_edit.setPlaceholderText("Transmission period code, 0 to 7")
        form.addRow("MD level:", self.md_level_edit)
        form.addRow("MEP ID:", self.mep_id_edit)
        form.addRow("MEG ID name:", self.maid_edit)
        form.addRow("RDI:", self.rdi_check)
        form.addRow("Period code:", self.period_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.md_level_edit, self.mep_id_edit, self.maid_edit, self.rdi_check, self.period_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> CfmCcmConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 CCMs.")
        values = {}
        for label, edit in (("MD level", self.md_level_edit), ("MEP ID", self.mep_id_edit), ("period code", self.period_edit)):
            text = edit.text().strip()
            if not text.isdigit():
                raise ValueError(f"The {label} must be a whole number.")
            values[label] = int(text)
        return CfmCcmConfig(
            iface=iface,
            md_level=values["MD level"],
            mep_id=values["MEP ID"],
            maid=self.maid_edit.text(),
            rdi=self.rdi_check.isChecked(),
            period=values["period code"],
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: CfmCcmConfig,
        stop_event: threading.Event,
        on_progress: Callable[[CfmCcmStats], None],
    ) -> CfmCcmStats:
        return run_cfm_ccm(config, stop_event, on_progress)

    def _format_status(self, stats: CfmCcmStats) -> str:
        return stats.status or f"CCMs sent: {stats.frames}"
