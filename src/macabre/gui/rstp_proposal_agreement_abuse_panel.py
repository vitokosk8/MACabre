"""Panel for the RSTP proposal and agreement abuse attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.rstp_proposal_agreement_abuse import (
    RstpProposalAgreementConfig,
    RstpProposalAgreementStats,
    run_rstp_proposal_agreement,
)
from macabre.gui.base_panel import AttackPanel


class RstpProposalAgreementAbusePanel(AttackPanel):
    title = "RSTP Proposal/Agreement Abuse"
    description = (
        "Sends RST BPDUs that carry a proposal or an agreement from the port under test. A port that "
        "accepts them can move to forwarding without waiting for the timers. Record how fast the switch "
        "moves the port and whether it logs the handshake. Use only with authorization."
    )
    default_interval = 2.0

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.mode_edit = QLineEdit("proposal")
        self.mode_edit.setPlaceholderText("proposal or agreement")
        self.root_priority_edit = QLineEdit("0")
        self.root_priority_edit.setPlaceholderText("Root priority, multiple of 4096")
        self.bridge_priority_edit = QLineEdit("0")
        self.bridge_priority_edit.setPlaceholderText("Bridge priority, multiple of 4096")
        form.addRow("Mode:", self.mode_edit)
        form.addRow("Root priority:", self.root_priority_edit)
        form.addRow("Bridge priority:", self.bridge_priority_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.mode_edit, self.root_priority_edit, self.bridge_priority_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> RstpProposalAgreementConfig:
        root = self.root_priority_edit.text().strip()
        bridge = self.bridge_priority_edit.text().strip()
        if not root.isdigit() or not bridge.isdigit():
            raise ValueError("Root and bridge priority must be whole numbers.")
        return RstpProposalAgreementConfig(
            iface=iface,
            mode=self.mode_edit.text().strip().lower(),
            root_priority=int(root),
            bridge_priority=int(bridge),
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: RstpProposalAgreementConfig,
        stop_event: threading.Event,
        on_progress: Callable[[RstpProposalAgreementStats], None],
    ) -> RstpProposalAgreementStats:
        return run_rstp_proposal_agreement(config, stop_event, on_progress)

    def _format_status(self, stats: RstpProposalAgreementStats) -> str:
        if stats.status:
            return stats.status
        return f"RST BPDUs sent: {stats.frames}"
