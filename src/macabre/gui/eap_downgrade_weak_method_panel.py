"""Panel for the EAP downgrade / weak method attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.eap_downgrade_weak_method import (
    EAP_TYPE_MD5,
    EapDowngradeConfig,
    EapDowngradeStats,
    run_eap_downgrade,
)
from macabre.gui.base_panel import AttackPanel


class EapDowngradePanel(AttackPanel):
    title = "EAP Downgrade / Weak Method Abuse"
    description = (
        "Runs the first steps of an 802.1X exchange from a port you control: EAPOL-Start, the identity you give, "
        "then a Nak that proposes a legacy EAP method (MD5 by default) to the authenticator's method request. "
        "It completes no method and sends no credential. Record whether the authenticator and its server then "
        "send a request for the legacy method. Use only with authorization."
    )
    default_interval = 3.0
    show_frame_controls = False  # the run is one exchange; the frame count does not apply

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.source_mac_edit = QLineEdit()
        self.source_mac_edit.setPlaceholderText("Supplicant MAC for the exchange: 02:00:00:00:00:b0")
        self.identity_edit = QLineEdit("lab-user")
        self.identity_edit.setPlaceholderText("Identity to send, 1 to 64 bytes")
        self.method_edit = QLineEdit(str(EAP_TYPE_MD5))
        self.method_edit.setPlaceholderText("Legacy method type proposed in the Nak, 4 = MD5")
        self.timeout_edit = QLineEdit("3")
        self.timeout_edit.setPlaceholderText("Seconds to wait for each request, up to 10")
        form.addRow("Supplicant MAC:", self.source_mac_edit)
        form.addRow("Identity:", self.identity_edit)
        form.addRow("Nak method type:", self.method_edit)
        form.addRow("Response timeout:", self.timeout_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.source_mac_edit, self.identity_edit, self.method_edit, self.timeout_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> EapDowngradeConfig:
        method = self.method_edit.text().strip()
        if not method.isdigit():
            raise ValueError("The Nak method type must be a whole number.")
        try:
            timeout = float(self.timeout_edit.text().strip() or "3")
        except ValueError as exc:
            raise ValueError("The response timeout must be a number.") from exc
        return EapDowngradeConfig(
            iface=iface,
            source_mac=self.source_mac_edit.text(),
            identity=self.identity_edit.text(),
            desired_method=int(method),
            response_timeout=timeout,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: EapDowngradeConfig,
        stop_event: threading.Event,
        on_progress: Callable[[EapDowngradeStats], None],
    ) -> EapDowngradeStats:
        return run_eap_downgrade(config, stop_event, on_progress)

    def _format_status(self, stats: EapDowngradeStats) -> str:
        return stats.status or f"Identity requests answered: {stats.identity_requests}"
