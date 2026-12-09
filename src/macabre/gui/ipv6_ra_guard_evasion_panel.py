"""Panel for the IPv6 RA Guard evasion attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.ipv6_ra_guard_evasion import (
    MAX_FRAMES_PER_FORM,
    FORMS,
    RaGuardEvasionConfig,
    RaGuardEvasionStats,
    run_ra_guard_evasion,
)
from macabre.gui.base_panel import AttackPanel


class RaGuardEvasionPanel(AttackPanel):
    title = "IPv6 RA Guard Evasion"
    description = (
        "Sends the same Router Advertisement in three forms: plain, behind a Destination Options header, and "
        "split into two IPv6 fragments. Run it from a port under test and record which forms reach the hosts. "
        "The module does not read the switch's RA Guard. Use only with authorization."
    )
    default_interval = 0.5
    show_frame_controls = False  # frames per form are set in the Frames field below

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.source_mac_edit = QLineEdit()
        self.source_mac_edit.setPlaceholderText("Advertised router MAC: 02:00:00:00:00:a0")
        self.prefix_edit = QLineEdit("2001:db8:bad::/64")
        self.lifetime_edit = QLineEdit("1800")
        self.lifetime_edit.setPlaceholderText("Router lifetime, seconds")
        self.forms_edit = QLineEdit(", ".join(FORMS))
        self.forms_edit.setPlaceholderText("Comma-separated: " + ", ".join(FORMS))
        self.frames_edit = QLineEdit("1")
        self.frames_edit.setPlaceholderText(f"Advertisements per form, 1 to {MAX_FRAMES_PER_FORM}")
        form.addRow("Router MAC:", self.source_mac_edit)
        form.addRow("Prefix (/64):", self.prefix_edit)
        form.addRow("Router lifetime:", self.lifetime_edit)
        form.addRow("Forms:", self.forms_edit)
        form.addRow("Advertisements per form:", self.frames_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (
            self.source_mac_edit, self.prefix_edit, self.lifetime_edit, self.forms_edit, self.frames_edit,
        ):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> RaGuardEvasionConfig:
        lifetime = self.lifetime_edit.text().strip()
        frames = self.frames_edit.text().strip()
        if not lifetime.isdigit() or not frames.isdigit():
            raise ValueError("Router lifetime and advertisements per form must be whole numbers.")
        forms = tuple(part.strip() for part in self.forms_edit.text().split(",") if part.strip())
        return RaGuardEvasionConfig(
            iface=iface,
            source_mac=self.source_mac_edit.text(),
            prefix=self.prefix_edit.text().strip(),
            router_lifetime=int(lifetime),
            forms=forms,
            frames_per_form=int(frames),
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: RaGuardEvasionConfig,
        stop_event: threading.Event,
        on_progress: Callable[[RaGuardEvasionStats], None],
    ) -> RaGuardEvasionStats:
        return run_ra_guard_evasion(config, stop_event, on_progress)

    def _format_status(self, stats: RaGuardEvasionStats) -> str:
        if stats.status:
            return stats.status
        parts = [f"{name}: {count}" for name, count in stats.sent.items()]
        return "Advertisements sent per form: " + (", ".join(parts) if parts else "none")
