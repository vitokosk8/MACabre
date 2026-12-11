"""Panel for the HSR / PRP redundancy abuse attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QComboBox, QFormLayout, QLineEdit

from macabre.attacks.hsr_prp_redundancy_abuse import (
    MODES,
    SCHEMES,
    RedundancyConfig,
    RedundancyStats,
    run_redundancy_abuse,
)
from macabre.gui.base_panel import AttackPanel


class HsrPrpRedundancyAbusePanel(AttackPanel):
    title = "HSR / PRP Redundancy Abuse"
    description = (
        "Sends forged HSR-tagged frames (EtherType 0x892F) or PRP-trailered frames from this port that claim the source "
        "MAC you enter. Repeat mode reuses one sequence number, so receivers may discard the claimed node's frames as "
        "duplicates. Advance mode rises from the start number. Neither protocol authenticates the tag or trailer. The "
        "suffix value, the LAN identifiers and the LSDU size definition are not verified against the standard. Run it "
        "only on a lab network."
    )
    default_interval = 0.5

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.scheme_combo = QComboBox()
        self.scheme_combo.addItems(list(SCHEMES))
        self.mode_combo = QComboBox()
        self.mode_combo.addItems(list(MODES))
        self.mode_combo.setCurrentText("advance")
        self.source_edit = QLineEdit("")
        self.source_edit.setPlaceholderText("Claimed node MAC; empty = this interface's MAC")
        self.destination_edit = QLineEdit("ff:ff:ff:ff:ff:ff")
        self.path_edit = QLineEdit("0")
        self.path_edit.setPlaceholderText("HSR path, 0 to 15")
        self.lan_edit = QLineEdit("0xA")
        self.lan_edit.setPlaceholderText("PRP LAN identifier, 0 to 15")
        self.sequence_edit = QLineEdit("100")
        self.sequence_edit.setPlaceholderText("First sequence number, 0 to 65535")
        self.ethertype_edit = QLineEdit("0x0800")
        self.ethertype_edit.setPlaceholderText("Payload EtherType, 0x0600 to 0xFFFF")
        self.payload_edit = QLineEdit("00 01 02 03")
        self.payload_edit.setPlaceholderText("Payload as hex octets, 1 to 1400 octets")
        form.addRow("Scheme:", self.scheme_combo)
        form.addRow("Sequence mode:", self.mode_combo)
        form.addRow("Claimed MAC:", self.source_edit)
        form.addRow("Destination:", self.destination_edit)
        form.addRow("HSR path:", self.path_edit)
        form.addRow("PRP LAN:", self.lan_edit)
        form.addRow("First sequence:", self.sequence_edit)
        form.addRow("Payload EtherType:", self.ethertype_edit)
        form.addRow("Payload (hex):", self.payload_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.scheme_combo, self.mode_combo, self.source_edit, self.destination_edit, self.path_edit,
                       self.lan_edit, self.sequence_edit, self.ethertype_edit, self.payload_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> RedundancyConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 frames.")
        numbers = {}
        for label, edit in (("HSR path", self.path_edit), ("PRP LAN", self.lan_edit),
                            ("sequence", self.sequence_edit), ("EtherType", self.ethertype_edit)):
            try:
                numbers[label] = int(edit.text().strip(), 0)
            except ValueError as exc:
                raise ValueError(f"The {label} must be a number, such as 0x0800 or 100.") from exc
        try:
            payload = bytes.fromhex(self.payload_edit.text().replace(" ", ""))
        except ValueError as exc:
            raise ValueError("The payload must be hex octets, such as 00 01 02 03.") from exc
        return RedundancyConfig(
            iface=iface,
            scheme=self.scheme_combo.currentText(),
            source_mac=self.source_edit.text().strip(),
            destination=self.destination_edit.text().strip(),
            path=numbers["HSR path"],
            lan_id=numbers["PRP LAN"],
            sequence_start=numbers["sequence"],
            sequence_mode=self.mode_combo.currentText(),
            inner_ethertype=numbers["EtherType"],
            payload=payload,
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: RedundancyConfig,
        stop_event: threading.Event,
        on_progress: Callable[[RedundancyStats], None],
    ) -> RedundancyStats:
        return run_redundancy_abuse(config, stop_event, on_progress)

    def _format_status(self, stats: RedundancyStats) -> str:
        return stats.status or f"Redundancy frames sent: {stats.frames}"
