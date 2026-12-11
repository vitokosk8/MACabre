import struct
import threading

import pytest

from macabre.attacks import iec61850_goose_spoofing as goose
from macabre.attacks.iec61850_goose_spoofing import GooseConfig

SOURCE = "02:00:00:00:00:c0"
TIMESTAMP = 0x65000000


def config(**overrides):
    values = dict(iface="eth9", source_mac=SOURCE, count=3, interval=0.001)
    values.update(overrides)
    return GooseConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def read_tlvs(data):
    """Decode a list of (tag, value) pairs with short or long BER lengths (test helper, not the module)."""
    out, i = [], 0
    while i < len(data):
        tag, first = data[i], data[i + 1]
        if first & 0x80:
            n = first & 0x7F
            length = int.from_bytes(data[i + 2:i + 2 + n], "big")
            start = i + 2 + n
        else:
            length, start = first, i + 2
        out.append((tag, data[start:start + length]))
        i = start + length
    return out


def fields_of(payload):
    """The field map of the goosePDU in a GOOSE payload (test helper)."""
    apdu = payload[8:]
    assert apdu[0] == goose.TAG_GOOSE_PDU
    _tag, body = read_tlvs(apdu)[0]
    return dict(read_tlvs(body))


def test_ethertype_and_destination_are_goose():
    raw = bytes(goose.build_goose_frame(config(), SOURCE, 1, 0, TIMESTAMP))

    assert raw[0:6] == bytes.fromhex("010ccd010001")
    assert raw[6:12] == bytes.fromhex("0200000000c0")
    assert raw[12:14] == b"\x88\xb8"


def test_header_has_appid_length_and_zero_reserved_fields():
    payload = goose.build_goose_payload(config(appid=0x1234), 1, 0, TIMESTAMP)
    appid, length, res1, res2 = struct.unpack(">HHHH", payload[:8])

    assert appid == 0x1234
    assert length == len(payload)  # counts from APPID, header included
    assert res1 == 0 and res2 == 0


def test_fields_are_present_in_standard_table_order_with_expected_values():
    payload = goose.build_goose_payload(config(value=True), 7, 2, TIMESTAMP)
    fields = fields_of(payload)

    assert fields[goose.TAG_GOCB_REF] == b"MACabre/LLN0$GO$gcb01"
    assert fields[goose.TAG_ST_NUM] == struct.pack(">I", 7)
    assert fields[goose.TAG_SQ_NUM] == struct.pack(">I", 2)
    assert fields[goose.TAG_SIMULATION] == b"\x00"
    assert len(fields[goose.TAG_T]) == 8


def test_order_of_top_level_fields_matches_the_table():
    apdu = goose.build_goose_apdu(config(), 1, 0, TIMESTAMP)
    _tag, body = read_tlvs(apdu)[0]
    tags = [tag for tag, _value in read_tlvs(body)]

    assert tags == [0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0xAB]


def test_boolean_true_is_ff_and_false_is_00_inside_all_data():
    true_payload = goose.build_goose_payload(config(value=True), 1, 0, TIMESTAMP)
    false_payload = goose.build_goose_payload(config(value=False), 1, 0, TIMESTAMP)

    assert bytes.fromhex("8301ff") in true_payload
    assert bytes.fromhex("830100") in false_payload


def test_simulation_flag_sets_the_apdu_field():
    fields = fields_of(goose.build_goose_payload(config(simulation=True), 1, 0, TIMESTAMP))

    assert fields[goose.TAG_SIMULATION] == b"\xff"


def test_long_form_length_is_used_above_127_octets():
    encoded = goose.ber_tlv(0x80, b"x" * 200)

    assert encoded[:3] == bytes([0x80, 0x81, 200])


def test_spoof_mode_raises_stnum_each_frame_and_keeps_sqnum_zero():
    frames = goose.goose_frames(config(mode="spoof", st_num=5, count=3), SOURCE, TIMESTAMP)
    stnums = [fields_of(bytes(f)[14:])[goose.TAG_ST_NUM] for f in frames]
    sqnums = [fields_of(bytes(f)[14:])[goose.TAG_SQ_NUM] for f in frames]

    assert stnums == [struct.pack(">I", v) for v in (5, 6, 7)]
    assert sqnums == [struct.pack(">I", 0)] * 3


def test_replay_mode_sends_identical_frames():
    frames = goose.goose_frames(config(mode="replay", count=3), SOURCE, TIMESTAMP)

    assert len({bytes(f) for f in frames}) == 1
    assert len(frames) == 3


def test_run_sends_each_frame_on_the_interface():
    sent = []
    stats = goose.run_goose(config(count=2), threading.Event(), lambda _s: None, send=capture(sent))

    assert [iface for iface, _frame in sent] == ["eth9", "eth9"]
    assert stats.frames == 2


def test_stop_event_ends_the_run_early():
    stop = threading.Event()
    stop.set()
    sent = []

    stats = goose.run_goose(config(count=5), stop, lambda _s: None, send=capture(sent))

    assert sent == []
    assert stats.frames == 0


def test_dry_run_sends_nothing():
    sent = []

    stats = goose.run_goose(config(dry_run=True), threading.Event(), lambda _s: None, send=capture(sent))

    assert sent == []
    assert "Dry run" in stats.status


def test_mac_is_read_from_the_interface_when_not_given():
    sent = []

    def fake_run(args):
        return "2: eth9: <BROADCAST,MULTICAST,UP> mtu 1500 link/ether 02:00:00:00:00:99 brd ff:ff:ff:ff:ff:ff"

    stats = goose.run_goose(config(source_mac="", count=1), threading.Event(), lambda _s: None,
                            run=fake_run, send=capture(sent))

    assert stats.source_mac == "02:00:00:00:00:99"
    assert sent


def test_destination_must_be_goose_multicast():
    with pytest.raises(ValueError):
        config(destination="02:00:00:00:00:01")


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError):
        config(mode="capture")


def test_appid_out_of_range_is_rejected():
    with pytest.raises(ValueError):
        config(appid=0x4000)


def test_long_gocb_ref_is_rejected():
    with pytest.raises(ValueError):
        config(gocb_ref="x" * 65)


def test_tatl_must_be_positive():
    with pytest.raises(ValueError):
        config(tatl_ms=0)


@pytest.mark.parametrize("field", ["st_num", "sq_num", "conf_rev"])
def test_32_bit_fields_are_bounded(field):
    with pytest.raises(ValueError):
        config(**{field: 0x1_0000_0000})


@pytest.mark.parametrize("count", [0, 21])
def test_count_bounds(count):
    with pytest.raises(ValueError):
        config(count=count)


@pytest.mark.parametrize("interval", [0.0, 10.5])
def test_interval_bounds(interval):
    with pytest.raises(ValueError):
        config(interval=interval)
