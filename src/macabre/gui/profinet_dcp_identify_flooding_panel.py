"""Panel for the PROFINET DCP Identify flooding attack."""

from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtWidgets import QFormLayout, QLineEdit

from macabre.attacks.profinet_dcp_identify_flooding import (
    DCP_MULTICAST,
    DcpFloodConfig,
    DcpFloodStats,
    run_profinet_dcp_flood,
)
from macabre.gui.base_panel import AttackPanel


class ProfinetDcpIdentifyFloodingPanel(AttackPanel):
    title = "PROFINET DCP Identify Flooding"
    description = (
        "Sends a stream of PROFINET DCP Identify requests to the DCP multicast address, one per interval, each "
        "with a new Xid. Every device that answers spends time on the reply, and the replies add traffic. The "
        "tool does not read the replies. Watch the devices' response times and the cyclic traffic on the segment "
        "during the run. The option and suboption codes of the All selector and the request response delay are "
        "not verified against the standard. Use only on a segment you are authorized to test."
    )
    default_interval = 0.01

    def _add_extra_controls(self, form: QFormLayout) -> None:
        self.destination_edit = QLineEdit(DCP_MULTICAST)
        self.destination_edit.setPlaceholderText("Destination MAC; the DCP multicast address by default")
        self.xid_edit = QLineEdit("0x00000001")
        self.xid_edit.setPlaceholderText("First Xid, 0x00000000 to 0xFFFFFFFF")
        form.addRow("Destination:", self.destination_edit)
        form.addRow("First Xid:", self.xid_edit)

    def _set_extra_controls_enabled(self, enabled: bool) -> None:
        for widget in (self.destination_edit, self.xid_edit):
            widget.setEnabled(enabled)

    def _make_config(self, iface: str, count: int, interval: float, dry_run: bool) -> DcpFloodConfig:
        if count < 1:
            raise ValueError("Set the count to between 1 and 1000 requests.")
        try:
            xid_start = int(self.xid_edit.text().strip(), 0)
        except ValueError as exc:
            raise ValueError("The first Xid must be a number, such as 0x00000001.") from exc
        return DcpFloodConfig(
            iface=iface,
            destination=self.destination_edit.text().strip(),
            xid_start=xid_start,
            count=count,
            interval=interval,
            dry_run=dry_run,
        )

    def _run_attack(
        self,
        config: DcpFloodConfig,
        stop_event: threading.Event,
        on_progress: Callable[[DcpFloodStats], None],
    ) -> DcpFloodStats:
        return run_profinet_dcp_flood(config, stop_event, on_progress)

    def _format_status(self, stats: DcpFloodStats) -> str:
        return stats.status or f"DCP Identify requests sent: {stats.frames}"
