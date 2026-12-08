"""Panel for the MST region spoofing attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.mst_region_spoofing import (
    DIGEST_LENGTH,
    MstRegionSpoofingConfig,
    MstRegionSpoofingStats,
    run_mst_region_spoofing,
)
from macabre.gui.base_panel import AttackPanel


class MstRegionSpoofingPanel(AttackPanel):
    title = "MST Region Spoofing"
    description = (
        "Sends MST BPDUs that claim a region name, revision and configuration digest you choose, from the "
        "port under test. Record whether the switch accepts the sender as part of its region, and whether "
        "it reports the mismatch. The digest is the value you give; the module does not compute it from a "
        "VLAN mapping. Use only with authorization."
    )
    default_interval = 2.0

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.name_edit = QLineEdit("MACABRE")
        self.name_edit.setPlaceholderText("Region name, up to 32 bytes")
        self.revision_edit = QLineEdit("0")
        self.revision_edit.setPlaceholderText("Revision level, 0 to 65535")
        self.digest_edit = QLineEdit("00" * DIGEST_LENGTH)
        self.digest_edit.setPlaceholderText(f"Configuration digest, {DIGEST_LENGTH * 2} hex characters")
        self.root_priority_edit = QLineEdit("0")
        self.root_priority_edit.setPlaceholderText("CIST root priority, multiple of 4096")
        self.bridge_priority_edit = QLineEdit("0")
        self.bridge_priority_edit.setPlaceholderText("Bridge priority, multiple of 4096")
        form.addRow("Region name:", self.name_edit)
        form.addRow("Revision:", self.revision_edit)
        form.addRow("Digest (hex):", self.digest_edit)
        form.addRow("Root priority:", self.root_priority_edit)
        form.addRow("Bridge priority:", self.bridge_priority_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (
            self.name_edit, self.revision_edit, self.digest_edit,
            self.root_priority_edit, self.bridge_priority_edit,
        ):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> MstRegionSpoofingConfig:
        revision = self.revision_edit.text().strip()
        root = self.root_priority_edit.text().strip()
        bridge = self.bridge_priority_edit.text().strip()
        if not revision.isdigit() or not root.isdigit() or not bridge.isdigit():
            raise ValueError("Revision and priorities must be whole numbers.")
        return MstRegionSpoofingConfig(
            iface=iface,
            region_name=self.name_edit.text(),
            revision=int(revision),
            digest_hex=self.digest_edit.text().strip(),
            root_priority=int(root),
            bridge_priority=int(bridge),
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: MstRegionSpoofingConfig,
        stop_event: threading.Event,
        on_progress: Callable[[MstRegionSpoofingStats], None],
    ) -> MstRegionSpoofingStats:
        return run_mst_region_spoofing(config, stop_event, on_progress)

    def _format_status(self, stats: MstRegionSpoofingStats) -> str:
        if stats.status:
            return stats.status
        return f"MST BPDUs sent: {stats.frames}"
