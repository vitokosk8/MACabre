"""Panel for the Ethernet OAM spoofing attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.ethernet_oam_spoofing import (
    DEFAULT_FLAGS,
    OamLoopbackConfig,
    OamLoopbackStats,
    run_ethernet_oam_loopback,
)
from macabre.gui.base_panel import AttackPanel


class EthernetOamSpoofingPanel(AttackPanel):
    title = "Ethernet OAM Spoofing"
    description = (
        "Sends IEEE 802.3ah Loopback Control OAMPDUs from this port, to the OAM peer on the link. The enable command "
        "asks the peer to enter remote loopback, which takes the link out of service for its traffic; disable asks it "
        "to leave loopback. Record the peer's port state and whether the link carries traffic after the run. "
        "Use only with authorization."
    )
    default_interval = 1.0

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.command_edit = QLineEdit("enable")
        self.command_edit.setPlaceholderText("enable or disable remote loopback")
        self.flags_edit = QLineEdit(hex(DEFAULT_FLAGS))
        self.flags_edit.setPlaceholderText("OAMPDU flags, 0 to 0xFFFF, for example 0x0010")
        form.addRow("Command:", self.command_edit)
        form.addRow("OAMPDU flags:", self.flags_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.command_edit, self.flags_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> OamLoopbackConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 OAMPDUs.")
        try:
            flags = int(self.flags_edit.text().strip() or "0", 0)
        except ValueError as exc:
            raise ValueError("The flags must be a number, for example 0x0010.") from exc
        return OamLoopbackConfig(
            iface=iface,
            command=self.command_edit.text().strip().lower(),
            flags=flags,
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: OamLoopbackConfig,
        stop_event: threading.Event,
        on_progress: Callable[[OamLoopbackStats], None],
    ) -> OamLoopbackStats:
        return run_ethernet_oam_loopback(config, stop_event, on_progress)

    def _format_status(self, stats: OamLoopbackStats) -> str:
        return stats.status or f"OAMPDUs sent: {stats.frames}"
