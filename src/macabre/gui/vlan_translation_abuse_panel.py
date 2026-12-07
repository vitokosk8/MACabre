"""Panel for the VLAN translation abuse attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.vlan_translation_abuse import (
    VlanTranslationAbuseConfig,
    VlanTranslationAbuseStats,
    run_vlan_translation_abuse,
)
from macabre.gui.base_panel import AttackPanel


class VlanTranslationAbusePanel(AttackPanel):
    title = "VLAN Translation Abuse"
    description = (
        "Sends one ARP probe per source VLAN you list, each tagged with that VLAN, from the port "
        "under test. Then check on the far side which VLAN each probe leaves in, and compare with "
        "the switch's translation table. The module does not read the table or decide whether a "
        "mapping is wrong. Use only with authorization."
    )
    default_interval = 0.5
    show_frame_controls = False  # frames per VLAN are set in the Frames field below

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.vlans_edit = QLineEdit()
        self.vlans_edit.setPlaceholderText("Source VLANs, comma-separated: 10, 20, 30")
        self.probe_edit = QLineEdit("192.0.2.1")
        self.frames_edit = QLineEdit("1")
        self.frames_edit.setPlaceholderText("Probes per VLAN, 1 to 10")
        form.addRow("Source VLANs:", self.vlans_edit)
        form.addRow("Probe IP:", self.probe_edit)
        form.addRow("Probes per VLAN:", self.frames_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.vlans_edit, self.probe_edit, self.frames_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> VlanTranslationAbuseConfig:
        parts = [part.strip() for part in self.vlans_edit.text().split(",") if part.strip()]
        if not parts or not all(part.isdigit() for part in parts):
            raise ValueError("Source VLANs must be a comma-separated list of whole numbers.")
        frames = self.frames_edit.text().strip()
        if not frames.isdigit():
            raise ValueError("Probes per VLAN must be a whole number.")
        return VlanTranslationAbuseConfig(
            iface=iface,
            source_vlans=tuple(int(part) for part in parts),
            probe_ip=self.probe_edit.text(),
            frames_per_vlan=int(frames),
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: VlanTranslationAbuseConfig,
        stop_event: threading.Event,
        on_progress: Callable[[VlanTranslationAbuseStats], None],
    ) -> VlanTranslationAbuseStats:
        return run_vlan_translation_abuse(config, stop_event, on_progress)

    def _format_status(self, stats: VlanTranslationAbuseStats) -> str:
        if stats.status:
            return stats.status
        parts = [f"VLAN {vlan}: {count}" for vlan, count in stats.sent.items()]
        return "Probes sent per source VLAN: " + (", ".join(parts) if parts else "none")
