"""Panel for the EtherCAT frame injection attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QComboBox, QFormLayout, QLineEdit

from macabre.attacks.ethercat_frame_injection import (
    COMMANDS,
    EthercatConfig,
    EthercatStats,
    run_ethercat_injection,
)
from macabre.gui.base_panel import AttackPanel


class EthercatFrameInjectionPanel(AttackPanel):
    title = "EtherCAT Frame Injection"
    description = (
        "Sends forged EtherCAT command frames (EtherType 0x88A4) with the command, index, address and data you enter. "
        "EtherCAT does not authenticate its datagrams, so a slave may act on the data. A write command changes slave "
        "memory, and the machine it drives may move: use it only with the machine de-energized or behind a safety "
        "system. The module does not read the replies. Byte order of the address and the frame length, and the WKC "
        "behaviour, are not verified against the standard."
    )
    default_interval = 0.5

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.command_combo = QComboBox()
        self.command_combo.addItems(list(COMMANDS))
        self.command_combo.setCurrentText("LWR")
        self.index_edit = QLineEdit("1")
        self.index_edit.setPlaceholderText("First datagram index, 0 to 255")
        self.address_edit = QLineEdit("0x00010000")
        self.address_edit.setPlaceholderText("Address, 0x00000000 to 0xFFFFFFFF")
        self.data_edit = QLineEdit("01 02 03 04")
        self.data_edit.setPlaceholderText("Data as hex octets, 1 to 1024 octets")
        self.destination_edit = QLineEdit("ff:ff:ff:ff:ff:ff")
        self.destination_edit.setPlaceholderText("Ethernet destination; broadcast by default")
        form.addRow("Command:", self.command_combo)
        form.addRow("First index:", self.index_edit)
        form.addRow("Address:", self.address_edit)
        form.addRow("Data (hex):", self.data_edit)
        form.addRow("Destination:", self.destination_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.command_combo, self.index_edit, self.address_edit, self.data_edit,
                       self.destination_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> EthercatConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 20 frames.")
        try:
            index = int(self.index_edit.text().strip(), 0)
        except ValueError as exc:
            raise ValueError("The first index must be a number, such as 1.") from exc
        try:
            address = int(self.address_edit.text().strip(), 0)
        except ValueError as exc:
            raise ValueError("The address must be a number, such as 0x00010000.") from exc
        try:
            data = bytes.fromhex(self.data_edit.text().replace(" ", ""))
        except ValueError as exc:
            raise ValueError("The data must be hex octets, such as 01 02 03 04.") from exc
        return EthercatConfig(
            iface=iface,
            command=self.command_combo.currentText(),
            index=index,
            address=address,
            data=data,
            destination=self.destination_edit.text().strip(),
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: EthercatConfig,
        stop_event: threading.Event,
        on_progress: Callable[[EthercatStats], None],
    ) -> EthercatStats:
        return run_ethercat_injection(config, stop_event, on_progress)

    def _format_status(self, stats: EthercatStats) -> str:
        return stats.status or f"EtherCAT frames sent: {stats.frames}"
