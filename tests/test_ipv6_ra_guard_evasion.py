import threading

import pytest
from scapy.all import Ether
from scapy.layers.inet6 import ICMPv6ND_RA, IPv6, IPv6ExtHdrDestOpt, IPv6ExtHdrFragment

from macabre.attacks import ipv6_ra_guard_evasion as ragx
from macabre.attacks.ipv6_ra_guard_evasion import RaGuardEvasionConfig

ATTACKER = "02:00:00:00:00:a0"
LINK_OUTPUT = f"2: eth9: <UP> mtu 1500 link/ether {ATTACKER} brd ff:ff:ff:ff:ff:ff"


def config(**overrides):
    values = dict(iface="eth9", source_mac=ATTACKER, interval=0.2)
    values.update(overrides)
    return RaGuardEvasionConfig(**values)


def capture(sent):
    return lambda frame, iface, verbose: sent.append((iface, frame))


def test_plain_form_is_a_single_router_advertisement_without_extension_headers():
    frames = ragx.build_form(config(), "plain")

    assert len(frames) == 1
    assert frames[0].haslayer(ICMPv6ND_RA)
    assert not frames[0].haslayer(IPv6ExtHdrDestOpt)
    assert not frames[0].haslayer(IPv6ExtHdrFragment)
    assert frames[0][IPv6].hlim == 255
    assert frames[0][Ether].dst == "33:33:00:00:00:01"


def test_ext_header_form_puts_destination_options_before_icmpv6():
    frame = ragx.build_form(config(), "ext-header")[0]

    assert frame[IPv6].nh == 60
    assert frame.haslayer(IPv6ExtHdrDestOpt)
    assert frame[IPv6ExtHdrDestOpt].nh == 58
    assert frame.haslayer(ICMPv6ND_RA)


def test_fragmented_form_is_two_fragments_with_the_icmpv6_header_in_the_first():
    frames = ragx.build_form(config(), "fragmented")

    assert len(frames) == 2
    first, second = frames[0][IPv6ExtHdrFragment], frames[1][IPv6ExtHdrFragment]
    assert first.offset == 0 and first.m == 1
    assert second.offset == 1 and second.m == 0
    assert first.nh == 58 and second.nh == 58
    assert first.id == second.id
    assert not frames[0].haslayer(ICMPv6ND_RA)  # the RA is split across the fragments


def test_reassembled_fragments_match_the_plain_icmpv6_bytes_and_checksum():
    plain = bytes(ragx.build_form(config(), "plain")[0])[14:]          # IPv6 onward
    frames = ragx.build_form(config(), "fragmented")
    reassembled = bytes(frames[0])[14 + 40 + 8:] + bytes(frames[1])[14 + 40 + 8:]

    assert reassembled == plain[40:]


def test_run_sends_each_form_in_order_and_counts_them():
    sent = []
    stats = ragx.run_ra_guard_evasion(
        config(forms=("fragmented", "plain"), frames_per_form=2),
        threading.Event(),
        lambda _s: None,
        send=capture(sent),
    )

    assert stats.sent == {"fragmented": 2, "plain": 2}
    assert len(sent) == 2 * 2 + 2 * 1  # two fragments per fragmented send, one per plain send
    assert all(iface == "eth9" for iface, _ in sent)


def test_dry_run_sends_nothing():
    sent = []
    stats = ragx.run_ra_guard_evasion(
        config(dry_run=True), threading.Event(), lambda _s: None, send=capture(sent)
    )

    assert sent == []
    assert "Nothing sent" in stats.status


def test_stop_event_ends_the_run_before_sending():
    sent = []
    stop = threading.Event()
    stop.set()
    stats = ragx.run_ra_guard_evasion(config(), stop, lambda _s: None, send=capture(sent))

    assert sent == []
    assert stats.sent == {form: 0 for form in ragx.FORMS}


@pytest.mark.parametrize(
    "overrides",
    [
        {"source_mac": "ff:ff:ff:ff:ff:ff"},
        {"prefix": "not-a-prefix"},
        {"prefix": "2001:db8::/48"},
        {"router_lifetime": 0},
        {"forms": ()},
        {"forms": ("plain", "bogus")},
        {"frames_per_form": 0},
        {"frames_per_form": ragx.MAX_FRAMES_PER_FORM + 1},
        {"interval": 0.01},
    ],
)
def test_invalid_configuration_is_rejected(overrides):
    with pytest.raises(ValueError):
        config(**overrides)
