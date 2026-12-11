"""Panel for the provider Ethernet OAM abuse attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QComboBox, QFormLayout, QLineEdit, QSpinBox

from macabre.attacks.provider_ethernet_oam_abuse import (
    ProviderOamConfig,
    ProviderOamStats,
    run_provider_oam,
)
from macabre.gui.base_panel import AttackPanel


class ProviderEthernetOamAbusePanel(AttackPanel):
    title = "Provider Ethernet OAM Abuse"
    description = (
        "Sends ITU-T Y.1731 / IEEE 802.1ag CFM loopback (LBM, opcode 3) or linktrace (LTM, opcode 5) messages from this "
        "port, claiming the maintenance domain level and origin MAC you enter. A provider network that accepts these "
        "from a customer port may answer them or relay them, which can change the results of a service test or the path "
        "shown by the provider's tools. The first TLV offsets, the LTM flags and the linktrace multicast address are not "
        "verified against the sources used. Run it only on a lab provider network."
    )
    default_interval = 0.5

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.mode_combo = QComboBox()
        self.mode_combo.addItems(["loopback", "linktrace"])
        self.level_spin = QSpinBox()
        self.level_spin.setRange(0, 7)
        self.level_spin.setValue(4)
        self.source_edit = QLineEdit("")
        self.source_edit.setPlaceholderText("Claimed origin MEP MAC; empty = this interface's MAC")
        self.target_edit = QLineEdit("02:00:00:00:00:c2")
        self.target_edit.setPlaceholderText("Target MAC (LBM destination or LTM target)")
        self.transaction_edit = QLineEdit("1")
        self.transaction_edit.setPlaceholderText("First transaction identifier, 0 to 4294967295")
        self.ttl_edit = QLineEdit("64")
        self.ttl_edit.setPlaceholderText("LTM TTL, 0 to 255 (linktrace only)")
        form.addRow("Mode:", self.mode_combo)
        form.addRow("Maintenance level:", self.level_spin)
        form.addRow("Origin MAC:", self.source_edit)
        form.addRow("Target MAC:", self.target_edit)
        form.addRow("Transaction ID:", self.transaction_edit)
        form.addRow("LTM TTL:", self.ttl_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.mode_combo, self.level_spin, self.source_edit, self.target_edit, self.transaction_edit,
                       self.ttl_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> ProviderOamConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 messages.")
        numbers = {}
        for label, edit in (("transaction ID", self.transaction_edit), ("TTL", self.ttl_edit)):
            try:
                numbers[label] = int(edit.text().strip(), 0)
            except ValueError as exc:
                raise ValueError(f"The {label} must be a number, such as 1 or 64.") from exc
        return ProviderOamConfig(
            iface=iface,
            mode=self.mode_combo.currentText(),
            level=self.level_spin.value(),
            source_mac=self.source_edit.text().strip(),
            target_mac=self.target_edit.text().strip(),
            transaction_id=numbers["transaction ID"],
            ttl=numbers["TTL"],
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: ProviderOamConfig,
        stop_event: threading.Event,
        on_progress: Callable[[ProviderOamStats], None],
    ) -> ProviderOamStats:
        return run_provider_oam(config, stop_event, on_progress)

    def _format_status(self, stats: ProviderOamStats) -> str:
        return stats.status or f"OAM messages sent: {stats.frames}"
