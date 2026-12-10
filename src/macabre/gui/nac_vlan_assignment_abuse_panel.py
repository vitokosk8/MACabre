"""Panel for the NAC VLAN assignment probe."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.nac_vlan_assignment_abuse import (
    NacVlanProbeConfig,
    NacVlanProbeStats,
    run_nac_vlan_probe,
)
from macabre.gui.base_panel import AttackPanel


class NacVlanAssignmentAbusePanel(AttackPanel):
    title = "NAC VLAN Assignment Abuse"
    description = (
        "Runs one 802.1X identity exchange per identity you list, from a supplicant port you control: EAPOL-Start, "
        "then the identity answer. It records whether each identity gets EAP-Success, EAP-Failure or a request for a "
        "method. It cannot see the VLAN: read the VLAN each accepted identity received on the switch port, after the "
        "run. Use only with authorization."
    )
    default_interval = 3.0
    show_frame_controls = False  # each identity is one exchange; the frame count does not apply

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.source_mac_edit = QLineEdit()
        self.source_mac_edit.setPlaceholderText("Supplicant MAC for the exchanges: 02:00:00:00:00:e0")
        self.identities_edit = QLineEdit("guest, contractor, staff")
        self.identities_edit.setPlaceholderText("Identities to test, comma-separated, up to 20")
        self.timeout_edit = QLineEdit("3")
        self.timeout_edit.setPlaceholderText("Seconds to wait for each answer, up to 10")
        form.addRow("Supplicant MAC:", self.source_mac_edit)
        form.addRow("Identities:", self.identities_edit)
        form.addRow("Response timeout:", self.timeout_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.source_mac_edit, self.identities_edit, self.timeout_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> NacVlanProbeConfig:
        identities = tuple(part.strip() for part in self.identities_edit.text().split(",") if part.strip())
        try:
            timeout = float(self.timeout_edit.text().strip() or "3")
        except ValueError as exc:
            raise ValueError("The response timeout must be a number.") from exc
        return NacVlanProbeConfig(
            iface=iface,
            source_mac=self.source_mac_edit.text(),
            identities=identities,
            response_timeout=timeout,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: NacVlanProbeConfig,
        stop_event: threading.Event,
        on_progress: Callable[[NacVlanProbeStats], None],
    ) -> NacVlanProbeStats:
        return run_nac_vlan_probe(config, stop_event, on_progress)

    def _format_status(self, stats: NacVlanProbeStats) -> str:
        if stats.status:
            return stats.status
        last = ", ".join(f"{name}: {outcome}" for name, outcome in stats.results[-3:])
        return f"Identities tested: {len(stats.results)}. {last}"
