import struct
import threading

import pytest

from macabre.attacks import ptp_grandmaster_change_audit as audit
from macabre.attacks.ptp_grandmaster_change_audit import (
    Announce,
    GrandmasterAuditConfig,
    GrandmasterState,
    normalize_identity,
    parse_announce,
)

GM_A = "aa" * 8
GM_B = "bb" * 8
GM_C = "cc" * 8


def announce_frame(identity, priority1=128, clock_class=6, accuracy=0x21, variance=0x4E5D, priority2=128, domain=0,
                   ethertype=0x88F7, msg_type=audit.MSG_ANNOUNCE):
    header = bytearray(34)
    header[0] = msg_type
    header[1] = 0x02
    header[4] = domain
    body = bytearray(30)
    body[13] = priority1
    body[14] = clock_class
    body[15] = accuracy
    body[16:18] = struct.pack(">H", variance)
    body[18] = priority2
    body[19:27] = bytes.fromhex(identity)
    return (bytes.fromhex("0180c2000000") + bytes.fromhex("020000000001") + struct.pack(">H", ethertype)
            + bytes(header) + bytes(body))


def msg(identity, priority1=128, clock_class=6, accuracy=0x21, variance=0x4E5D, priority2=128, domain=0):
    return Announce(domain=domain, identity=identity, priority1=priority1, clock_class=clock_class,
                    clock_accuracy=accuracy, variance=variance, priority2=priority2)


def test_parse_reads_the_quality_fields_and_identity():
    parsed = parse_announce(announce_frame(GM_A, priority1=100, clock_class=7, accuracy=0x20, variance=0x1234,
                                           priority2=90, domain=4))

    assert parsed.identity == GM_A
    assert parsed.priority1 == 100
    assert parsed.clock_class == 7
    assert parsed.clock_accuracy == 0x20
    assert parsed.variance == 0x1234
    assert parsed.priority2 == 90
    assert parsed.domain == 4


def test_parse_ignores_other_message_types_and_ethertypes():
    assert parse_announce(announce_frame(GM_A, msg_type=0x0)) is None
    assert parse_announce(announce_frame(GM_A, ethertype=0x0800)) is None


def test_parse_ignores_truncated_frames():
    assert parse_announce(bytes(40)) is None


def test_one_grandmaster_raises_nothing():
    state = GrandmasterState()

    assert state.add(msg(GM_A)) == []
    assert state.add(msg(GM_A)) == []


def test_a_worse_clock_announcing_raises_nothing():
    state = GrandmasterState()
    state.add(msg(GM_A, priority1=100))

    assert state.add(msg(GM_B, priority1=200)) == []


def test_a_better_clock_claim_is_flagged_and_becomes_the_record():
    state = GrandmasterState()
    state.add(msg(GM_A, priority1=128))

    findings = state.add(msg(GM_B, priority1=100))

    assert [f.kind for f in findings] == ["better_grandmaster_claim"]
    assert state.record[0].identity == GM_B


def test_a_better_claim_is_reported_once_per_clock():
    state = GrandmasterState()
    state.add(msg(GM_A, priority1=128))
    state.add(msg(GM_B, priority1=100))

    assert state.add(msg(GM_B, priority1=100)) == []


def test_tie_on_quality_with_a_different_identity_is_flagged():
    state = GrandmasterState()
    state.add(msg(GM_A, priority1=128))

    findings = state.add(msg(GM_B, priority1=128))

    assert [f.kind for f in findings] == ["quality_tie_with_different_identity"]


def test_clock_class_decides_before_identity():
    state = GrandmasterState()
    state.add(msg(GM_B, clock_class=248))

    findings = state.add(msg(GM_A, clock_class=6))

    assert [f.kind for f in findings] == ["better_grandmaster_claim"]


def test_domains_are_tracked_separately():
    state = GrandmasterState()
    state.add(msg(GM_A, priority1=128, domain=0))

    assert state.add(msg(GM_B, priority1=100, domain=1)) == []


def test_unlisted_grandmaster_is_flagged_only_when_a_list_is_given():
    state = GrandmasterState(known=frozenset({GM_A}))

    findings = state.add(msg(GM_C))

    assert "unlisted_grandmaster" in [f.kind for f in findings]
    assert GrandmasterState().add(msg(GM_C)) == []


@pytest.mark.parametrize("value", ["zz" * 8, "aa" * 7])
def test_normalize_identity_rejects_bad_values(value):
    with pytest.raises(ValueError):
        normalize_identity(value)


def test_config_rejects_bad_identity():
    with pytest.raises(ValueError):
        GrandmasterAuditConfig(iface="eth0", known_grandmasters=("nope",))


class FakeSniffer:
    def __init__(self, iface, store, prn, filter):
        self.prn = prn
        self.filter = filter
        self.stopped = False

    def start(self):
        pass

    def stop(self):
        self.stopped = True


def test_dry_run_captures_nothing():
    stats = audit.run_grandmaster_audit(GrandmasterAuditConfig(iface="eth0", dry_run=True), threading.Event(),
                                        lambda _s: None, sniffer_factory=FakeSniffer)

    assert "Dry run" in stats.status
    assert stats.frames_seen == 0


def test_run_reports_a_better_claim_and_stops_the_sniffer():
    sniffers = []

    def factory(**kwargs):
        sniffer = FakeSniffer(**kwargs)
        sniffers.append(sniffer)
        return sniffer

    class Packet:
        def __init__(self, raw):
            self.raw = raw

        def __bytes__(self):
            return self.raw

    stop = threading.Event()
    holder = {}

    def driver():
        holder["stats"] = audit.run_grandmaster_audit(
            GrandmasterAuditConfig(iface="eth0"), stop, lambda _s: None,
            run=lambda args: "link/ether 02:00:00:00:00:99 brd ff:ff:ff:ff:ff:ff",
            sniffer_factory=factory,
        )

    thread = threading.Thread(target=driver)
    thread.start()
    while not sniffers:
        pass
    sniffers[0].prn(Packet(announce_frame(GM_A, priority1=128)))
    sniffers[0].prn(Packet(announce_frame(GM_B, priority1=100)))
    stop.set()
    thread.join(timeout=5)

    stats = holder["stats"]
    assert sniffers[0].filter == "ether proto 0x88f7"
    assert sniffers[0].stopped
    assert [f.kind for f in stats.findings] == ["better_grandmaster_claim"]
    assert "lead for review" in stats.status
