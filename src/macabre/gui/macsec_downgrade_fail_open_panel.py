"""Panel for the MACsec downgrade / fail-open abuse attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.macsec_downgrade_fail_open import (
    DowngradeConfig,
    DowngradeStats,
    run_macsec_downgrade,
)
from macabre.gui.base_panel import AttackPanel


class MacsecDowngradeFailOpenPanel(AttackPanel):
    title = "MACsec Downgrade / Fail-Open Abuse"
    description = (
        "Sends plain Ethernet frames, with no SecTAG, from this port onto a segment that should require MACsec. "
        "The frames carry no key. If the port that should require MACsec forwards them, its configuration is "
        "permissive or fails open. The result depends on that port's configuration, so check the other side of "
        "the segment yourself. Use only with authorization."
    )
    default_interval = 1.0

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.ethertype_edit = QLineEdit("0x0800")
        self.ethertype_edit.setPlaceholderText("EtherType, 0x0600 to 0xFFFF; 0x88E5 is refused")
        self.payload_edit = QLineEdit("MACabre downgrade probe")
        self.payload_edit.setPlaceholderText("Payload, 1 to 1400 characters")
        form.addRow("EtherType:", self.ethertype_edit)
        form.addRow("Payload:", self.payload_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.ethertype_edit, self.payload_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> DowngradeConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 frames.")
        text = self.ethertype_edit.text().strip().lower()
        try:
            ethertype = int(text, 16) if text.startswith("0x") else int(text)
        except ValueError as exc:
            raise ValueError("The EtherType must be a number, such as 0x0800.") from exc
        payload = self.payload_edit.text().encode("utf-8")
        return DowngradeConfig(
            iface=iface,
            ethertype=ethertype,
            payload=payload,
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: DowngradeConfig,
        stop_event: threading.Event,
        on_progress: Callable[[DowngradeStats], None],
    ) -> DowngradeStats:
        return run_macsec_downgrade(config, stop_event, on_progress)

    def _format_status(self, stats: DowngradeStats) -> str:
        return stats.status or f"Plain frames sent: {stats.frames}"
