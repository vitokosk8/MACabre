"""Panel for the PTP / IEEE 1588 spoofing attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QCheckBox, QFormLayout, QLineEdit

from macabre.attacks.ptp_ieee1588_spoofing import (
    DEFAULT_DESTINATION,
    PtpConfig,
    PtpStats,
    run_ptp_spoofing,
)
from macabre.gui.base_panel import AttackPanel


class PtpIeee1588SpoofingPanel(AttackPanel):
    title = "PTP / IEEE 1588 Spoofing"
    description = (
        "Sends PTP Sync and Follow_Up messages (EtherType 0x88F7) that claim a time shifted by the offset you enter. "
        "PTP does not authenticate these messages in the default profiles, so a client may move its clock. This is not "
        "the grandmaster election attack: it sends no Announce messages. Check the clients' offsets and time alarms "
        "during the run. The timestamp layout, the source port identity size, the control field values and the "
        "transportSpecific value are not verified against the standard. Use only on a lab timing network."
    )
    default_interval = 0.5

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.destination_edit = QLineEdit(DEFAULT_DESTINATION)
        self.destination_edit.setPlaceholderText("PTP multicast, 01:1b:19:00:00:00 by default")
        self.domain_edit = QLineEdit("0")
        self.domain_edit.setPlaceholderText("Domain number, 0 to 255")
        self.clock_edit = QLineEdit("0011 22ff fe33 4455")
        self.clock_edit.setPlaceholderText("Claimed clock identity, 8 hex octets")
        self.port_edit = QLineEdit("1")
        self.port_edit.setPlaceholderText("Port number, 0 to 65535")
        self.offset_edit = QLineEdit("5000000000")
        self.offset_edit.setPlaceholderText("Shift in nanoseconds, -1e12 to 1e12")
        self.base_edit = QLineEdit("")
        self.base_edit.setPlaceholderText("Claimed time base in ns; empty = this host's clock")
        self.sequence_edit = QLineEdit("0")
        self.sequence_edit.setPlaceholderText("First sequenceId, 0 to 65535")
        self.one_step_check = QCheckBox("One-step Sync (no Follow_Up)")
        form.addRow("Destination:", self.destination_edit)
        form.addRow("Domain:", self.domain_edit)
        form.addRow("Clock identity:", self.clock_edit)
        form.addRow("Port number:", self.port_edit)
        form.addRow("Offset (ns):", self.offset_edit)
        form.addRow("Time base (ns):", self.base_edit)
        form.addRow("First sequenceId:", self.sequence_edit)
        form.addRow("Mode:", self.one_step_check)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.destination_edit, self.domain_edit, self.clock_edit, self.port_edit, self.offset_edit,
                       self.base_edit, self.sequence_edit, self.one_step_check):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> PtpConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 exchanges.")
        numbers = {}
        for label, edit in (("domain", self.domain_edit), ("port number", self.port_edit),
                            ("offset", self.offset_edit), ("sequence", self.sequence_edit)):
            try:
                numbers[label] = int(edit.text().strip(), 0)
            except ValueError as exc:
                raise ValueError(f"The {label} must be a number, such as 0 or 5000000000.") from exc
        base_text = self.base_edit.text().strip()
        try:
            base = int(base_text, 0) if base_text else None
        except ValueError as exc:
            raise ValueError("The time base must be a number in nanoseconds, or empty.") from exc
        try:
            clock = bytes.fromhex(self.clock_edit.text().replace(" ", ""))
        except ValueError as exc:
            raise ValueError("The clock identity must be hex octets, such as 0011 22ff fe33 4455.") from exc
        return PtpConfig(
            iface=iface,
            destination=self.destination_edit.text().strip(),
            domain=numbers["domain"],
            clock_identity=clock,
            port_number=numbers["port number"],
            offset_ns=numbers["offset"],
            base_time_ns=base,
            one_step=self.one_step_check.isChecked(),
            sequence_start=numbers["sequence"],
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: PtpConfig,
        stop_event: threading.Event,
        on_progress: Callable[[PtpStats], None],
    ) -> PtpStats:
        return run_ptp_spoofing(config, stop_event, on_progress)

    def _format_status(self, stats: PtpStats) -> str:
        return stats.status or f"PTP messages sent: {stats.frames}"
