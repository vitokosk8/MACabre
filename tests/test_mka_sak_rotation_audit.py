import threading

import pytest

from macabre.attacks import mka_sak_rotation_audit as audit
from macabre.attacks.mka_sak_rotation_audit import (
    DistributedSak,
    SakRotationAuditConfig,
    SakRotationState,
    parse_distributed_saks,
    parse_rotation,
)

CKN = "aa" * 16
SRC_A = "02:00:00:00:00:a1"
SRC_B = "02:00:00:00:00:b1"
MI_A = "11" * 12
WRAP_1 = bytes(range(24))
WRAP_2 = bytes(range(1, 25))


def sak_set(key_number, wrapped, an=0):
    body = bytes([an]) + key_number.to_bytes(4, "big") + wrapped
    return bytes([audit.PARAMETER_SET_TYPE_DISTRIBUTED_SAK]) + len(body).to_bytes(2, "big") + body


def mkpdu_frame(src, key_server=False, sets=(), ckn=CKN):
    flags = 0x80 if key_server else 0x00
    basic_body = bytes([1, 10, flags, 0]) + bytes.fromhex(MI_A) + (1).to_bytes(4, "big") + bytes(4) + bytes.fromhex(ckn)
    basic_body = basic_body[:3] + bytes([len(basic_body) - 4]) + basic_body[4:]
    body = basic_body + b"".join(sets)
    eapol = bytes([3, 0x05]) + len(body).to_bytes(2, "big")
    return bytes.fromhex("0180c2000003") + bytes.fromhex(src.replace(":", "")) + bytes.fromhex("888e") + eapol + body


def test_parse_reads_one_distributed_sak_set():
    saks = parse_distributed_saks(mkpdu_frame(SRC_A, key_server=True, sets=[sak_set(7, WRAP_1, an=1)]))

    assert saks == [DistributedSak(an=1, key_number=7, wrapped=WRAP_1)]


def test_parse_reads_several_sets_in_order():
    raw = mkpdu_frame(SRC_A, key_server=True, sets=[sak_set(1, WRAP_1), sak_set(2, WRAP_2)])

    assert [s.key_number for s in parse_distributed_saks(raw)] == [1, 2]


def test_frame_without_distributed_sak_gives_no_sets():
    assert parse_distributed_saks(mkpdu_frame(SRC_A, key_server=True)) == []


def test_parse_rotation_returns_none_for_other_frames():
    raw = bytearray(mkpdu_frame(SRC_A, sets=[sak_set(1, WRAP_1)]))
    raw[12:14] = b"\x08\x00"

    assert parse_rotation(bytes(raw)) is None


def test_truncated_set_is_not_read():
    raw = mkpdu_frame(SRC_A, key_server=True, sets=[sak_set(1, WRAP_1)])[:-5]

    assert parse_distributed_saks(raw) == []


def test_distributed_sak_from_a_key_server_raises_nothing():
    state = SakRotationState()
    basic, saks = parse_rotation(mkpdu_frame(SRC_A, key_server=True, sets=[sak_set(1, WRAP_1)]))

    assert state.add(basic, saks) == []


def test_distributed_sak_from_a_non_key_server_is_flagged():
    state = SakRotationState()
    basic, saks = parse_rotation(mkpdu_frame(SRC_B, key_server=False, sets=[sak_set(1, WRAP_1)]))

    assert [f.kind for f in state.add(basic, saks)] == ["distributed_sak_from_non_key_server"]


def test_key_number_going_down_is_a_regression():
    state = SakRotationState()
    state.add(*parse_rotation(mkpdu_frame(SRC_A, key_server=True, sets=[sak_set(9, WRAP_1)])))

    findings = state.add(*parse_rotation(mkpdu_frame(SRC_A, key_server=True, sets=[sak_set(4, WRAP_2)])))

    assert [f.kind for f in findings] == ["key_number_regression"]


def test_same_key_number_with_different_wrapped_sak_is_flagged():
    state = SakRotationState()
    state.add(*parse_rotation(mkpdu_frame(SRC_A, key_server=True, sets=[sak_set(3, WRAP_1)])))

    findings = state.add(*parse_rotation(mkpdu_frame(SRC_A, key_server=True, sets=[sak_set(3, WRAP_2)])))

    assert [f.kind for f in findings] == ["key_number_reused_with_new_sak"]


def test_same_key_number_with_same_wrapped_sak_is_not_flagged():
    state = SakRotationState()
    state.add(*parse_rotation(mkpdu_frame(SRC_A, key_server=True, sets=[sak_set(3, WRAP_1)])))

    assert state.add(*parse_rotation(mkpdu_frame(SRC_A, key_server=True, sets=[sak_set(3, WRAP_1)]))) == []


def test_increasing_key_numbers_are_not_flagged():
    state = SakRotationState()
    for kn in (1, 2, 3):
        assert state.add(*parse_rotation(mkpdu_frame(SRC_A, key_server=True, sets=[sak_set(kn, WRAP_1)]))) == []


def test_unknown_ckn_is_flagged_only_when_a_sak_is_present():
    state = SakRotationState(known_ckns=frozenset({"bb" * 16}))

    findings = state.add(*parse_rotation(mkpdu_frame(SRC_A, key_server=True, sets=[sak_set(1, WRAP_1)])))

    assert [f.kind for f in findings] == ["unknown_ckn"]


def test_config_rejects_bad_ckn():
    with pytest.raises(ValueError):
        SakRotationAuditConfig(iface="eth0", known_ckns=("zz",))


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
    stats = audit.run_sak_rotation_audit(SakRotationAuditConfig(iface="eth0", dry_run=True), threading.Event(),
                                         lambda _s: None, sniffer_factory=FakeSniffer)

    assert "Dry run" in stats.status
    assert stats.frames_seen == 0


def test_run_reports_findings_and_stops_the_sniffer():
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
        holder["stats"] = audit.run_sak_rotation_audit(
            SakRotationAuditConfig(iface="eth0"), stop, lambda _s: None,
            run=lambda args: "link/ether 02:00:00:00:00:99 brd ff:ff:ff:ff:ff:ff",
            sniffer_factory=factory,
        )

    thread = threading.Thread(target=driver)
    thread.start()
    while not sniffers:
        pass
    sniffers[0].prn(Packet(mkpdu_frame(SRC_B, key_server=False, sets=[sak_set(1, WRAP_1)])))
    stop.set()
    thread.join(timeout=5)

    stats = holder["stats"]
    assert sniffers[0].filter == "ether proto 0x888e"
    assert sniffers[0].stopped
    assert [f.kind for f in stats.findings] == ["distributed_sak_from_non_key_server"]
    assert "lead for review" in stats.status
