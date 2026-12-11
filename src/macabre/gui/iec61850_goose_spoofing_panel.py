"""Panel for the IEC 61850 GOOSE spoofing and replay attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QCheckBox, QComboBox, QFormLayout, QLineEdit

from macabre.attacks.iec61850_goose_spoofing import (
    DEFAULT_DESTINATION,
    MODES,
    GooseConfig,
    GooseStats,
    run_goose,
)
from macabre.gui.base_panel import AttackPanel


class Iec61850GooseSpoofingPanel(AttackPanel):
    title = "IEC 61850 GOOSE Spoofing and Replay"
    description = (
        "Publishes GOOSE frames (EtherType 0x88B8) that claim a publisher's gocbRef, data set, goID and APPID, with the "
        "status number, sequence number and boolean value you enter. Spoof mode raises the status number each frame; "
        "replay mode resends the same frame. GOOSE has no authentication, and a forged trip can open a breaker in a live "
        "substation. Run it only on a lab bus with the primary equipment disconnected. The goosePDU tag, the confRev and "
        "allData tags, and the integer encoding are not verified against the standard."
    )
    default_interval = 0.5

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.mode_combo = QComboBox()
        self.mode_combo.addItems(list(MODES))
        self.destination_edit = QLineEdit(DEFAULT_DESTINATION)
        self.destination_edit.setPlaceholderText("GOOSE multicast, 01:0c:cd:01:xx:xx")
        self.gocb_edit = QLineEdit("MACabre/LLN0$GO$gcb01")
        self.dat_set_edit = QLineEdit("MACabre/LLN0$dataset01")
        self.go_id_edit = QLineEdit("MACabre-IED")
        self.appid_edit = QLineEdit("0x0001")
        self.appid_edit.setPlaceholderText("APPID, 0x0000 to 0x3FFF")
        self.tatl_edit = QLineEdit("2000")
        self.tatl_edit.setPlaceholderText("Time allowed to live, milliseconds")
        self.conf_rev_edit = QLineEdit("1")
        self.st_num_edit = QLineEdit("1")
        self.st_num_edit.setPlaceholderText("First status number (stNum)")
        self.sq_num_edit = QLineEdit("0")
        self.sq_num_edit.setPlaceholderText("Sequence number (sqNum)")
        self.value_check = QCheckBox("Boolean value TRUE")
        self.value_check.setChecked(True)
        self.simulation_check = QCheckBox("Simulation flag set")
        form.addRow("Mode:", self.mode_combo)
        form.addRow("Destination:", self.destination_edit)
        form.addRow("gocbRef:", self.gocb_edit)
        form.addRow("datSet:", self.dat_set_edit)
        form.addRow("goID:", self.go_id_edit)
        form.addRow("APPID:", self.appid_edit)
        form.addRow("TAtL (ms):", self.tatl_edit)
        form.addRow("confRev:", self.conf_rev_edit)
        form.addRow("stNum:", self.st_num_edit)
        form.addRow("sqNum:", self.sq_num_edit)
        form.addRow("Value:", self.value_check)
        form.addRow("Simulation:", self.simulation_check)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.mode_combo, self.destination_edit, self.gocb_edit, self.dat_set_edit, self.go_id_edit,
                       self.appid_edit, self.tatl_edit, self.conf_rev_edit, self.st_num_edit, self.sq_num_edit,
                       self.value_check, self.simulation_check):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> GooseConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 frames.")
        numbers = {}
        for label, edit in (("APPID", self.appid_edit), ("TAtL", self.tatl_edit),
                            ("confRev", self.conf_rev_edit), ("stNum", self.st_num_edit),
                            ("sqNum", self.sq_num_edit)):
            try:
                numbers[label] = int(edit.text().strip(), 0)
            except ValueError as exc:
                raise ValueError(f"The {label} must be a number, such as 0x0001 or 2000.") from exc
        return GooseConfig(
            iface=iface,
            mode=self.mode_combo.currentText(),
            destination=self.destination_edit.text().strip(),
            gocb_ref=self.gocb_edit.text().strip(),
            dat_set=self.dat_set_edit.text().strip(),
            go_id=self.go_id_edit.text().strip(),
            appid=numbers["APPID"],
            tatl_ms=numbers["TAtL"],
            conf_rev=numbers["confRev"],
            st_num=numbers["stNum"],
            sq_num=numbers["sqNum"],
            value=self.value_check.isChecked(),
            simulation=self.simulation_check.isChecked(),
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: GooseConfig,
        stop_event: threading.Event,
        on_progress: Callable[[GooseStats], None],
    ) -> GooseStats:
        return run_goose(config, stop_event, on_progress)

    def _format_status(self, stats: GooseStats) -> str:
        return stats.status or f"GOOSE frames sent: {stats.frames}"
