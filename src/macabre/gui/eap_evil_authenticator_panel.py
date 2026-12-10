"""Panel for the EAP evil authenticator attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.eap_evil_authenticator import (
    EAP_TYPE_TLS,
    EapEvilAuthenticatorConfig,
    EapEvilAuthenticatorStats,
    run_eap_evil_authenticator,
)
from macabre.gui.base_panel import AttackPanel


class EapEvilAuthenticatorPanel(AttackPanel):
    title = "EAP Relay / Evil Authenticator"
    description = (
        "Plays the 802.1X authenticator role from a port you control, towards one supplicant MAC: it sends an "
        "EAP-Request/Identity, records the identity the supplicant answers with, then sends an EAP-Request for the "
        "method you choose (EAP-TLS, type 13, by default) and records the type of the answer. It relays nothing to a "
        "real authenticator and completes no method. Record whether the supplicant answers a device that is not its "
        "authenticator. Use only with authorization."
    )
    default_interval = 3.0
    show_frame_controls = False  # the run is one exchange; the frame count does not apply

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.target_mac_edit = QLineEdit()
        self.target_mac_edit.setPlaceholderText("Supplicant MAC to address: 02:00:00:00:00:c1")
        self.method_edit = QLineEdit(str(EAP_TYPE_TLS))
        self.method_edit.setPlaceholderText("Method type the fake authenticator requests, 4 to 254, 13 = TLS")
        self.timeout_edit = QLineEdit("3")
        self.timeout_edit.setPlaceholderText("Seconds to wait for each answer, up to 10")
        form.addRow("Supplicant MAC:", self.target_mac_edit)
        form.addRow("Method type requested:", self.method_edit)
        form.addRow("Response timeout:", self.timeout_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.target_mac_edit, self.method_edit, self.timeout_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> EapEvilAuthenticatorConfig:
        method = self.method_edit.text().strip()
        if not method.isdigit():
            raise ValueError("The method type must be a whole number.")
        try:
            timeout = float(self.timeout_edit.text().strip() or "3")
        except ValueError as exc:
            raise ValueError("The response timeout must be a number.") from exc
        return EapEvilAuthenticatorConfig(
            iface=iface,
            target_mac=self.target_mac_edit.text(),
            method_type=int(method),
            response_timeout=timeout,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: EapEvilAuthenticatorConfig,
        stop_event: threading.Event,
        on_progress: Callable[[EapEvilAuthenticatorStats], None],
    ) -> EapEvilAuthenticatorStats:
        return run_eap_evil_authenticator(config, stop_event, on_progress)

    def _format_status(self, stats: EapEvilAuthenticatorStats) -> str:
        return stats.status or (
            f"Identity: {stats.identity if stats.identity is not None else 'not answered yet'}"
        )
