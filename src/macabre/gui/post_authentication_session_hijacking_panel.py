"""Panel for the post-authentication session takeover attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.post_authentication_session_hijacking import (
    SessionTakeoverConfig,
    SessionTakeoverStats,
    run_session_takeover,
)
from macabre.gui.base_panel import AttackPanel


class PostAuthenticationSessionHijackingPanel(AttackPanel):
    title = "Post-Authentication Session Hijacking"
    description = (
        "Announces an authorized host's MAC and IP from this port, with gratuitous ARP that carries that host's "
        "identity. Use the MAC and IP of a host that is authorized on the port you test, after it goes quiet. "
        "It does not authenticate and does not decide whether the port is still authorized: check the switch's MAC "
        "table and the port's authorization state after the run. Use only with authorization."
    )
    default_interval = 1.0

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.victim_mac_edit = QLineEdit()
        self.victim_mac_edit.setPlaceholderText("MAC of the authorized host: 02:00:00:00:00:f0")
        self.victim_ip_edit = QLineEdit()
        self.victim_ip_edit.setPlaceholderText("IPv4 of the authorized host: 10.90.0.10")
        form.addRow("Victim MAC:", self.victim_mac_edit)
        form.addRow("Victim IP:", self.victim_ip_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.victim_mac_edit, self.victim_ip_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> SessionTakeoverConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 announcements.")
        return SessionTakeoverConfig(
            iface=iface,
            victim_mac=self.victim_mac_edit.text(),
            victim_ip=self.victim_ip_edit.text(),
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: SessionTakeoverConfig,
        stop_event: threading.Event,
        on_progress: Callable[[SessionTakeoverStats], None],
    ) -> SessionTakeoverStats:
        return run_session_takeover(config, stop_event, on_progress)

    def _format_status(self, stats: SessionTakeoverStats) -> str:
        return stats.status or f"Announcements sent: {stats.frames}"
