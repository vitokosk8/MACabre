"""Panel for the DHCP snooping binding abuse attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.dhcp_snooping_binding_abuse import (
    DhcpSnoopingBindingAbuseConfig,
    DhcpSnoopingBindingAbuseStats,
    run_dhcp_snooping_binding_abuse,
)
from macabre.gui.base_panel import AttackPanel


class DhcpSnoopingBindingAbusePanel(AttackPanel):
    title = "DHCP Snooping Binding Abuse"
    description = (
        "Sends DHCPREQUEST or DHCPRELEASE messages for a client MAC and address you choose, from an untrusted "
        "port. A switch that records or removes a binding from them can give the wrong identity to the "
        "protections that use its table. Record which messages it accepts. The module does not read the "
        "binding table. Use only with authorization."
    )
    default_interval = 1.0
    show_frame_controls = False  # the number of messages is set in the Messages field below

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.mode_edit = QLineEdit("request")
        self.mode_edit.setPlaceholderText("request or release")
        self.client_mac_edit = QLineEdit()
        self.client_mac_edit.setPlaceholderText("Client MAC to write in the message: 02:00:00:00:00:80")
        self.client_ip_edit = QLineEdit()
        self.client_ip_edit.setPlaceholderText("Address requested or released: 10.96.0.50")
        self.server_ip_edit = QLineEdit()
        self.server_ip_edit.setPlaceholderText("DHCP server address: 10.96.0.1")
        self.messages_edit = QLineEdit("1")
        self.messages_edit.setPlaceholderText("Messages, 1 to 100")
        form.addRow("Mode:", self.mode_edit)
        form.addRow("Client MAC:", self.client_mac_edit)
        form.addRow("Client IP:", self.client_ip_edit)
        form.addRow("Server IP:", self.server_ip_edit)
        form.addRow("Messages:", self.messages_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (
            self.mode_edit, self.client_mac_edit, self.client_ip_edit, self.server_ip_edit, self.messages_edit,
        ):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> DhcpSnoopingBindingAbuseConfig:
        messages = self.messages_edit.text().strip()
        if not messages.isdigit():
            raise ValueError("Messages must be a whole number.")
        return DhcpSnoopingBindingAbuseConfig(
            iface=iface,
            mode=self.mode_edit.text().strip().lower(),
            client_mac=self.client_mac_edit.text(),
            client_ip=self.client_ip_edit.text(),
            server_ip=self.server_ip_edit.text(),
            count=int(messages),
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: DhcpSnoopingBindingAbuseConfig,
        stop_event: threading.Event,
        on_progress: Callable[[DhcpSnoopingBindingAbuseStats], None],
    ) -> DhcpSnoopingBindingAbuseStats:
        return run_dhcp_snooping_binding_abuse(config, stop_event, on_progress)

    def _format_status(self, stats: DhcpSnoopingBindingAbuseStats) -> str:
        if stats.status:
            return stats.status
        return f"Messages sent: {stats.sent}"
