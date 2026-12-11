"""Panel for the TRILL control abuse attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QCheckBox, QFormLayout, QLineEdit

from macabre.attacks.trill_spb_control_abuse import (
    TrillConfig,
    TrillStats,
    run_trill_abuse,
)
from macabre.gui.base_panel import AttackPanel


class TrillSpbControlAbusePanel(AttackPanel):
    title = "TRILL / SPB Control Abuse"
    description = (
        "Sends TRILL-encapsulated data frames (EtherType 0x22F3) from this port, claiming the RBridge MAC and the ingress "
        "nickname you enter. A receiver that learns the inner source MAC behind that nickname may forward the station's "
        "frames to the claimed RBridge. Only the TRILL data plane is covered: SPB control messages are not implemented. "
        "The TRILL EtherType and the bit positions of the first header word are not verified against the sources used. "
        "Run it only on a lab campus."
    )
    default_interval = 0.5

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.source_edit = QLineEdit("")
        self.source_edit.setPlaceholderText("Claimed RBridge MAC; empty = this interface's MAC")
        self.next_hop_edit = QLineEdit("01:80:c2:00:00:40")
        self.next_hop_edit.setPlaceholderText("Outer destination: next-hop RBridge MAC or All-RBridges")
        self.ingress_edit = QLineEdit("0x0002")
        self.ingress_edit.setPlaceholderText("Ingress nickname, 0x0001 to 0xFFBF")
        self.egress_edit = QLineEdit("0x0003")
        self.egress_edit.setPlaceholderText("Egress nickname, 0x0001 to 0xFFBF")
        self.hop_edit = QLineEdit("20")
        self.hop_edit.setPlaceholderText("Hop count, 0 to 63")
        self.multi_check = QCheckBox("Multi-destination (M bit)")
        self.inner_source_edit = QLineEdit("02:00:00:00:00:e1")
        self.inner_source_edit.setPlaceholderText("End station MAC the receivers are asked to learn")
        form.addRow("Claimed RBridge MAC:", self.source_edit)
        form.addRow("Next hop:", self.next_hop_edit)
        form.addRow("Ingress nickname:", self.ingress_edit)
        form.addRow("Egress nickname:", self.egress_edit)
        form.addRow("Hop count:", self.hop_edit)
        form.addRow("Mode:", self.multi_check)
        form.addRow("Inner source MAC:", self.inner_source_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.source_edit, self.next_hop_edit, self.ingress_edit, self.egress_edit, self.hop_edit,
                       self.multi_check, self.inner_source_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> TrillConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 frames.")
        numbers = {}
        for label, edit in (("ingress nickname", self.ingress_edit), ("egress nickname", self.egress_edit),
                            ("hop count", self.hop_edit)):
            try:
                numbers[label] = int(edit.text().strip(), 0)
            except ValueError as exc:
                raise ValueError(f"The {label} must be a number, such as 0x0002 or 20.") from exc
        return TrillConfig(
            iface=iface,
            source_mac=self.source_edit.text().strip(),
            next_hop=self.next_hop_edit.text().strip(),
            egress_nickname=numbers["egress nickname"],
            ingress_nickname=numbers["ingress nickname"],
            hop_count=numbers["hop count"],
            multi_destination=self.multi_check.isChecked(),
            inner_source=self.inner_source_edit.text().strip(),
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: TrillConfig,
        stop_event: threading.Event,
        on_progress: Callable[[TrillStats], None],
    ) -> TrillStats:
        return run_trill_abuse(config, stop_event, on_progress)

    def _format_status(self, stats: TrillStats) -> str:
        return stats.status or f"TRILL frames sent: {stats.frames}"
