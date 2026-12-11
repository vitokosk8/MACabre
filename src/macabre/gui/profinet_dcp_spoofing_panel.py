"""Panel for the PROFINET DCP spoofing attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.profinet_dcp_spoofing import (
    DcpConfig,
    DcpStats,
    run_profinet_dcp,
)
from macabre.gui.base_panel import AttackPanel


class ProfinetDcpSpoofingPanel(AttackPanel):
    title = "PROFINET DCP Spoofing"
    description = (
        "Sends PROFINET DCP Identify responses from this port that claim the station name, vendor ID, device ID and "
        "IP address you enter. DCP does not authenticate its messages, so a DCP client may record the wrong device. "
        "After the run, check the DCP client's device list and any configuration it sends. Some option and suboption "
        "codes and the response delay are not verified against the standard. Use only with authorization."
    )
    default_interval = 1.0

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.station_edit = QLineEdit("MACabre-device")
        self.station_edit.setPlaceholderText("Station name, 1 to 240 characters")
        self.vendor_edit = QLineEdit("0x002A")
        self.vendor_edit.setPlaceholderText("Vendor ID, 0x0000 to 0xFFFF")
        self.device_edit = QLineEdit("0x0301")
        self.device_edit.setPlaceholderText("Device ID, 0x0000 to 0xFFFF")
        self.ip_edit = QLineEdit("192.0.2.50")
        self.ip_edit.setPlaceholderText("IPv4 address the fake device claims")
        form.addRow("Station name:", self.station_edit)
        form.addRow("Vendor ID:", self.vendor_edit)
        form.addRow("Device ID:", self.device_edit)
        form.addRow("IP address:", self.ip_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.station_edit, self.vendor_edit, self.device_edit, self.ip_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> DcpConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 responses.")
        numbers = {}
        for label, edit in (("vendor ID", self.vendor_edit), ("device ID", self.device_edit)):
            text = edit.text().strip()
            try:
                numbers[label] = int(text, 0)
            except ValueError as exc:
                raise ValueError(f"The {label} must be a number, such as 0x0301.") from exc
        return DcpConfig(
            iface=iface,
            station_name=self.station_edit.text().strip(),
            vendor_id=numbers["vendor ID"],
            device_id=numbers["device ID"],
            ip_address=self.ip_edit.text().strip(),
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: DcpConfig,
        stop_event: threading.Event,
        on_progress: Callable[[DcpStats], None],
    ) -> DcpStats:
        return run_profinet_dcp(config, stop_event, on_progress)

    def _format_status(self, stats: DcpStats) -> str:
        return stats.status or f"DCP responses sent: {stats.frames}"
