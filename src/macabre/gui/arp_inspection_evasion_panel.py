"""Panel for the ARP inspection evasion attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.arp_inspection_evasion import (
    MAX_FRAMES_PER_VARIANT,
    VARIANTS,
    ArpInspectionEvasionConfig,
    ArpInspectionEvasionStats,
    run_arp_inspection_evasion,
)
from macabre.gui.base_panel import AttackPanel


class ArpInspectionEvasionPanel(AttackPanel):
    title = "ARP Inspection Evasion"
    description = (
        "Sends ARP variants that Dynamic ARP Inspection may check differently: consistent requests "
        "and replies, a sender MAC that differs from the Ethernet source, an unbound sender IP, and "
        "a tagged ARP. Run it from a port you control, on the segment under test, and record which "
        "variants the switch lets through. Use only with authorization. This sends frames; it does "
        "not confirm that a switch accepted them."
    )
    default_interval = 0.5
    show_frame_controls = False  # frames per variant are set in the Frames field below

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.sender_mac_edit = QLineEdit()
        self.sender_mac_edit.setPlaceholderText("Bound MAC of this port: 02:00:00:00:00:30")
        self.sender_ip_edit = QLineEdit()
        self.sender_ip_edit.setPlaceholderText("Bound IP of this port: 10.95.0.30")
        self.target_ip_edit = QLineEdit()
        self.target_ip_edit.setPlaceholderText("IP the ARP asks about or announces: 10.95.0.1")
        self.decoy_mac_edit = QLineEdit("02:00:00:00:00:ee")
        self.unbound_ip_edit = QLineEdit("10.95.0.200")
        self.vlan_edit = QLineEdit("100")
        self.variants_edit = QLineEdit(", ".join(VARIANTS))
        self.variants_edit.setPlaceholderText("Comma-separated: " + ", ".join(VARIANTS))
        self.frames_edit = QLineEdit("1")
        self.frames_edit.setPlaceholderText(f"Frames per variant, 1 to {MAX_FRAMES_PER_VARIANT}")
        form.addRow("Sender MAC:", self.sender_mac_edit)
        form.addRow("Sender IP:", self.sender_ip_edit)
        form.addRow("Target IP:", self.target_ip_edit)
        form.addRow("Decoy MAC:", self.decoy_mac_edit)
        form.addRow("Unbound IP:", self.unbound_ip_edit)
        form.addRow("VLAN (tagged):", self.vlan_edit)
        form.addRow("Variants:", self.variants_edit)
        form.addRow("Frames:", self.frames_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (
            self.sender_mac_edit, self.sender_ip_edit, self.target_ip_edit, self.decoy_mac_edit,
            self.unbound_ip_edit, self.vlan_edit, self.variants_edit, self.frames_edit,
        ):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> ArpInspectionEvasionConfig:
        variants = tuple(part.strip() for part in self.variants_edit.text().split(",") if part.strip())
        try:
            frames = int(self.frames_edit.text() or "1")
            vlan = int(self.vlan_edit.text() or "100")
        except ValueError as exc:
            raise ValueError("Frames and VLAN must be whole numbers.") from exc
        return ArpInspectionEvasionConfig(
            iface=iface,
            sender_mac=self.sender_mac_edit.text(),
            sender_ip=self.sender_ip_edit.text(),
            target_ip=self.target_ip_edit.text(),
            decoy_mac=self.decoy_mac_edit.text(),
            unbound_ip=self.unbound_ip_edit.text(),
            vlan_id=vlan,
            variants=variants,
            frames_per_variant=frames,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: ArpInspectionEvasionConfig,
        stop_event: threading.Event,
        on_progress: Callable[[ArpInspectionEvasionStats], None],
    ) -> ArpInspectionEvasionStats:
        return run_arp_inspection_evasion(config, stop_event, on_progress)

    def _format_status(self, stats: ArpInspectionEvasionStats) -> str:
        if stats.status:
            return stats.status
        parts = [f"{name}: {count}" for name, count in stats.sent.items()]
        return "Frames sent per variant: " + (", ".join(parts) if parts else "none")
