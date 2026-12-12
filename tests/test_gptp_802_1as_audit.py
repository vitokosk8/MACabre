import struct
import threading

import pytest

from macabre.attacks import gptp_802_1as_audit as audit
from macabre.attacks.gptp_802_1as_audit import GptpAuditConfig, GptpAuditState, GptpMessage, normalize_source, parse_gptp

SOURCE_A = "aa" * 8 + "0001"
SOURCE_B = "bb" * 8 + "0001"


def frame(msg_type, source=SOURCE_A, domain=0, seq=1, tail=b""):
    header = bytearray(34)
    header[0] = msg_type
    header[1] = 0x02
    header[4] = domain
    header[20:30] = bytes.fromhex(source)
    header[30:32] = struct.pack(">H", seq)
    return (bytes.fromhex("0180c2000000") + bytes.fromhex("020000000001") + struct.pack(">H", 0x88F7)
            + bytes(header) + tail)


def follow_up_with_rate(raw_rate, seq=1, source=SOURCE_A):
    origin = bytes(10)
    tlv = (struct.pack(">HH", 0x0003, 28) + bytes.fromhex("0080c2") + bytes.fromhex("000001")
           + struct.pack(">i", raw_rate) + bytes(18))
    return frame(audit.MSG_FOLLOW_UP, source=source, seq=seq, tail=origin + tlv)


def msg(msg_type, source=SOURCE_A, domain=0, seq=1, rate=None):
    return GptpMessage(source_mac="02:00:00:00:00:01", msg_type=msg_type, domain=domain, source=source,
                       sequence=seq, rate_ppm=rate)


def test_parse_reads_type_domain_source_and_sequence():
    parsed = parse_gptp(frame(audit.MSG_SYNC, source=SOURCE_A, domain=3, seq=77))

    assert parsed.msg_type == audit.MSG_SYNC
    assert parsed.domain == 3
    assert parsed.source == SOURCE_A
    assert parsed.sequence == 77


def test_parse_ignores_frames_of_other_ethertypes():
    raw = bytearray(frame(audit.MSG_SYNC))
    raw[12:14] = b"\x08\x00"
    assert parse_gptp(bytes(raw)) is None


def test_parse_ignores_truncated_frames():
    assert parse_gptp(bytes(20)) is None


def test_parse_reads_rate_offset_from_follow_up():
    raw_rate = 2 ** 41 // 1000000 * 50  # about 50 ppm on the NOT verified scale
    parsed = parse_gptp(follow_up_with_rate(raw_rate))

    assert parsed.rate_ppm == pytest.approx(raw_rate / 2 ** 41 * 1e6)


def test_follow_up_without_organization_tlv_has_no_rate():
    parsed = parse_gptp(frame(audit.MSG_FOLLOW_UP, tail=bytes(10)))

    assert parsed.rate_ppm is None


def test_normalize_source_accepts_colons_and_rejects_bad_lengths():
    assert normalize_source("AA:" * 9 + "01") == ("aa" * 9 + "01")
    with pytest.raises(ValueError):
        normalize_source("aa:bb")
    with pytest.raises(ValueError):
        normalize_source("zz" * 10)


def test_one_sync_source_raises_nothing():
    state = GptpAuditState()

    assert state.add(msg(audit.MSG_SYNC, source=SOURCE_A, seq=1)) == []
    assert state.add(msg(audit.MSG_SYNC, source=SOURCE_A, seq=2)) == []


def test_two_sync_sources_in_one_domain_raise_competing_sources_once():
    state = GptpAuditState()
    state.add(msg(audit.MSG_SYNC, source=SOURCE_A))

    first = state.add(msg(audit.MSG_SYNC, source=SOURCE_B))
    second = state.add(msg(audit.MSG_SYNC, source=SOURCE_B, seq=2))

    assert [f.kind for f in first] == ["competing_sync_sources"]
    assert second == []


def test_two_sync_sources_in_different_domains_are_not_competing():
    state = GptpAuditState()
    state.add(msg(audit.MSG_SYNC, source=SOURCE_A, domain=0))

    assert state.add(msg(audit.MSG_SYNC, source=SOURCE_B, domain=1)) == []


def test_follow_up_matching_a_recent_sync_is_not_orphaned():
    state = GptpAuditState()
    state.add(msg(audit.MSG_SYNC, seq=5))

    assert state.add(msg(audit.MSG_FOLLOW_UP, seq=5)) == []


def test_follow_up_without_sync_is_an_orphan():
    state = GptpAuditState()

    findings = state.add(msg(audit.MSG_FOLLOW_UP, seq=9))

    assert [f.kind for f in findings] == ["orphan_follow_up"]


def test_follow_up_sync_outside_the_window_is_an_orphan():
    state = GptpAuditState()
    state.add(msg(audit.MSG_SYNC, seq=1))
    for seq in range(2, 2 + audit.RECENT_SYNC_WINDOW):
        state.add(msg(audit.MSG_SYNC, seq=seq))

    findings = state.add(msg(audit.MSG_FOLLOW_UP, seq=1))

    assert [f.kind for f in findings] == ["orphan_follow_up"]


def test_rate_offset_beyond_the_limit_is_flagged():
    state = GptpAuditState(max_rate_ppm=100.0)
    state.add(msg(audit.MSG_SYNC, seq=1))

    findings = state.add(msg(audit.MSG_FOLLOW_UP, seq=1, rate=250.0))

    assert [f.kind for f in findings] == ["rate_offset_out_of_bounds"]


def test_rate_offset_within_the_limit_is_not_flagged():
    state = GptpAuditState(max_rate_ppm=100.0)
    state.add(msg(audit.MSG_SYNC, seq=1))

    assert state.add(msg(audit.MSG_FOLLOW_UP, seq=1, rate=-40.0)) == []


def test_pdelay_response_from_unknown_source_is_flagged_when_list_given():
    state = GptpAuditState(known_sources=frozenset({SOURCE_A}))

    findings = state.add(msg(audit.MSG_PDELAY_RESP, source=SOURCE_B))

    assert [f.kind for f in findings] == ["unexpected_pdelay_responder"]


def test_pdelay_response_from_known_source_is_not_flagged():
    state = GptpAuditState(known_sources=frozenset({SOURCE_A}))

    assert state.add(msg(audit.MSG_PDELAY_RESP, source=SOURCE_A)) == []


def test_pdelay_response_is_not_checked_without_a_list():
    state = GptpAuditState()

    assert state.add(msg(audit.MSG_PDELAY_RESP, source=SOURCE_B)) == []


def test_config_rejects_bad_known_source_and_non_positive_limit():
    with pytest.raises(ValueError):
        GptpAuditConfig(iface="eth0", known_sources=("nope",))
    with pytest.raises(ValueError):
        GptpAuditConfig(iface="eth0", max_rate_ppm=0)


class FakeSniffer:
    def __init__(self, iface, store, prn, filter):
        self.prn = prn
        self.filter = filter
        self.started = False
        self.stopped = False

    def start(self):
        self.started = True

    def stop(self):
        self.stopped = True


def test_dry_run_captures_nothing():
    stats = audit.run_gptp_audit(GptpAuditConfig(iface="eth0", dry_run=True), threading.Event(), lambda _s: None,
                                 sniffer_factory=FakeSniffer)

    assert "Dry run" in stats.status
    assert stats.frames_seen == 0


def test_run_reports_findings_from_captured_frames_and_stops_the_sniffer():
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
    progress = []

    def feed_then_stop(stats_snapshot):
        progress.append(stats_snapshot)

    def run(args):
        return "2: eth0: <UP> link/ether 02:00:00:00:00:99 brd ff:ff:ff:ff:ff:ff"

    config = GptpAuditConfig(iface="eth0", known_sources=(SOURCE_A,))
    sniffer_holder = {}

    def driver():
        stats_result = audit.run_gptp_audit(config, stop, feed_then_stop, run=run, sniffer_factory=factory)
        sniffer_holder["stats"] = stats_result

    thread = threading.Thread(target=driver)
    thread.start()
    while not sniffers:
        pass
    sniffers[0].prn(Packet(frame(audit.MSG_PDELAY_RESP, source=SOURCE_B)))
    stop.set()
    thread.join(timeout=5)

    stats = sniffer_holder["stats"]
    assert sniffers[0].filter == "ether proto 0x88f7"
    assert sniffers[0].stopped
    assert [f.kind for f in stats.findings] == ["unexpected_pdelay_responder"]
    assert "lead for review" in stats.status
