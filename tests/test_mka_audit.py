import threading

import pytest

from macabre.attacks import mka_audit as audit
from macabre.attacks.mka_audit import MkaAuditConfig, MkaAuditState, MkaBasic, normalize_hex, parse_mka

CKN = "aa" * 16
OTHER_CKN = "bb" * 16
MI_A = "11" * 12
MI_B = "22" * 12
SRC_A = "02:00:00:00:00:a1"
SRC_B = "02:00:00:00:00:b1"


def mkpdu_frame(src, mi=MI_A, mn=1, key_server=False, ckn=CKN, priority=10):
    flags = 0x80 if key_server else 0x00
    basic = bytes([1, priority, flags, 0]) + bytes.fromhex(mi) + mn.to_bytes(4, "big") + bytes(4) + bytes.fromhex(ckn)
    body = basic[:3] + bytes([len(basic) - 4]) + basic[4:]
    eapol = bytes([3, audit.EAPOL_TYPE_MKA]) + len(body).to_bytes(2, "big")
    dst = bytes.fromhex("0180c2000003")
    return dst + bytes.fromhex(src.replace(":", "")) + bytes.fromhex("888e") + eapol + body


def msg(src=SRC_A, mi=MI_A, mn=1, key_server=False, ckn=CKN):
    return MkaBasic(source_mac=src, version=1, priority=10, key_server=key_server, mi=mi, mn=mn, ckn=ckn)


def test_parse_reads_basic_parameter_set_fields():
    parsed = parse_mka(mkpdu_frame(SRC_A, mi=MI_A, mn=7, key_server=True))

    assert parsed.source_mac == SRC_A
    assert parsed.version == 1
    assert parsed.key_server is True
    assert parsed.mi == MI_A
    assert parsed.mn == 7
    assert parsed.ckn == CKN


def test_parse_ignores_other_ethertypes():
    raw = bytearray(mkpdu_frame(SRC_A))
    raw[12:14] = b"\x08\x00"
    assert parse_mka(bytes(raw)) is None


def test_parse_ignores_other_eapol_types():
    raw = bytearray(mkpdu_frame(SRC_A))
    raw[15] = 0x01
    assert parse_mka(bytes(raw)) is None


def test_ckn_is_bounded_by_the_basic_length_so_a_following_set_is_not_read():
    basic = bytes([1, 10, 0, 0]) + bytes.fromhex(MI_A) + (1).to_bytes(4, "big") + bytes(4) + bytes.fromhex(CKN)
    basic = basic[:3] + bytes([len(basic) - 4]) + basic[4:]
    trailing = bytes([4]) + (3).to_bytes(2, "big") + b"\x00\x01\x02"
    body = basic + trailing
    eapol = bytes([3, audit.EAPOL_TYPE_MKA]) + len(body).to_bytes(2, "big")
    raw = bytes.fromhex("0180c2000003") + bytes.fromhex(SRC_A.replace(":", "")) + bytes.fromhex("888e") + eapol + body
    assert parse_mka(raw).ckn == CKN


def test_parse_ignores_truncated_frames():
    assert parse_mka(bytes(30)) is None


def test_key_server_bit_is_off_when_not_set():
    assert parse_mka(mkpdu_frame(SRC_A, key_server=False)).key_server is False


def test_normalize_hex_accepts_colons_and_rejects_odd_or_non_hex():
    assert normalize_hex("AA:BB") == "aabb"
    with pytest.raises(ValueError):
        normalize_hex("abc")
    with pytest.raises(ValueError):
        normalize_hex("zz")


def test_one_source_per_mi_raises_nothing():
    state = MkaAuditState()

    assert state.add(msg(src=SRC_A, mi=MI_A, mn=1)) == []
    assert state.add(msg(src=SRC_A, mi=MI_A, mn=2)) == []


def test_same_mi_from_two_sources_is_a_duplicate():
    state = MkaAuditState()
    state.add(msg(src=SRC_A, mi=MI_A))

    findings = state.add(msg(src=SRC_B, mi=MI_A))

    assert [f.kind for f in findings] == ["duplicate_mi"]


def test_duplicate_is_reported_once():
    state = MkaAuditState()
    state.add(msg(src=SRC_A, mi=MI_A))
    state.add(msg(src=SRC_B, mi=MI_A))

    assert state.add(msg(src=SRC_B, mi=MI_A, mn=2)) == []


def test_message_number_going_down_is_a_regression():
    state = MkaAuditState()
    state.add(msg(src=SRC_A, mi=MI_A, mn=9))

    findings = state.add(msg(src=SRC_A, mi=MI_A, mn=3))

    assert [f.kind for f in findings] == ["message_number_regression"]


def test_two_key_servers_for_one_ckn_conflict():
    state = MkaAuditState()
    state.add(msg(src=SRC_A, mi=MI_A, key_server=True))

    findings = state.add(msg(src=SRC_B, mi=MI_B, key_server=True))

    assert [f.kind for f in findings] == ["key_server_conflict"]


def test_key_servers_for_different_ckns_do_not_conflict():
    state = MkaAuditState()
    state.add(msg(src=SRC_A, mi=MI_A, key_server=True, ckn=CKN))

    assert state.add(msg(src=SRC_B, mi=MI_B, key_server=True, ckn=OTHER_CKN)) == []


def test_unknown_ckn_is_flagged_when_a_list_is_given():
    state = MkaAuditState(known_ckns=frozenset({CKN}))

    findings = state.add(msg(ckn=OTHER_CKN))

    assert [f.kind for f in findings] == ["unknown_ckn"]


def test_unknown_ckn_is_not_checked_without_a_list():
    assert MkaAuditState().add(msg(ckn=OTHER_CKN)) == []


def test_config_rejects_bad_ckn():
    with pytest.raises(ValueError):
        MkaAuditConfig(iface="eth0", known_ckns=("zz",))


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
    stats = audit.run_mka_audit(MkaAuditConfig(iface="eth0", dry_run=True), threading.Event(), lambda _s: None,
                                sniffer_factory=FakeSniffer)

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

    def run(args):
        return "link/ether 02:00:00:00:00:99 brd ff:ff:ff:ff:ff:ff"

    def driver():
        holder["stats"] = audit.run_mka_audit(MkaAuditConfig(iface="eth0"), stop, lambda _s: None, run=run,
                                              sniffer_factory=factory)

    thread = threading.Thread(target=driver)
    thread.start()
    while not sniffers:
        pass
    sniffers[0].prn(Packet(mkpdu_frame(SRC_A, mi=MI_A)))
    sniffers[0].prn(Packet(mkpdu_frame(SRC_B, mi=MI_A)))
    stop.set()
    thread.join(timeout=5)

    stats = holder["stats"]
    assert sniffers[0].filter == "ether proto 0x888e"
    assert sniffers[0].stopped
    assert [f.kind for f in stats.findings] == ["duplicate_mi"]
    assert "lead for review" in stats.status
