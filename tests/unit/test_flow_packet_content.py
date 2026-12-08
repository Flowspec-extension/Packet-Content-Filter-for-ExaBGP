"""Experimental IPv4 packet-content support through the native FlowSpec paths."""

from unittest.mock import Mock

import pytest

from exabgp.bgp.message.action import Action
from exabgp.bgp.message.open.capability.negotiated import Negotiated
from exabgp.bgp.message.update.attribute import Attribute
from exabgp.bgp.message.update.nlri.flow import Flow, FlowPacketContent
from exabgp.bgp.message.update.nlri.nlri import NLRI
from exabgp.configuration.grammar.error import ConfigError
from exabgp.configuration.grammar.read import read_command, read_text
from exabgp.configuration.grammar.tree.flow import announce_flow_words
from exabgp.protocol.family import AFI, SAFI
from exabgp.reactor.api import API

MATCH = 'packet-content ipv4 udp-payload 0 0x0058 0xffff'
COMMAND = f'flow destination 192.0.2.1/32 protocol udp destination-port =9000 {MATCH} discard'
WIRE = bytes.fromhex('16 01 20 c0000201 03 8111 05 912328 0e 12000002 0058 ffff')


def test_native_configuration_and_api_use_the_same_nlri() -> None:
    config = (
        'neighbor 127.0.0.2 { router-id 192.0.2.1; local-address 127.0.0.1; local-as 1; peer-as 2;'
        ' family { ipv4 flow; } flow { route content { match {'
        f' destination 192.0.2.1/32; protocol udp; destination-port =9000; {MATCH};'
        ' } then { discard; } } } }'
    )
    configured = read_text(config).neighbors[0].routes[0]
    (announced,), _ = read_command('ipv4', COMMAND, True)
    assert configured.nlri.pack_nlri(Negotiated.UNSET) == WIRE
    assert announced.nlri.pack_nlri(Negotiated.UNSET) == WIRE

    decoded, remaining = Flow.unpack_nlri(AFI.ipv4, SAFI.flow_ip, WIRE, Action.ANNOUNCE, False, Negotiated.UNSET)
    assert remaining == b''
    assert str(decoded) == str(announced.nlri)
    rendered = ' '.join(announce_flow_words(announced))
    (withdrawn,), _ = read_command('ipv4', f'flow {rendered}', False)
    assert withdrawn.nlri.index() == announced.nlri.index()
    api = API(Mock())
    (api_announced,) = api.api_flow(f'announce flow route {rendered}')
    (api_withdrawn,) = api.api_flow(f'withdraw flow route {rendered}')
    assert api_announced.nlri.pack_nlri(Negotiated.UNSET) == WIRE
    assert api_withdrawn.nlri.index() == api_announced.nlri.index()


def test_maximum_length_component_uses_extended_nlri_length() -> None:
    component = FlowPacketContent(2, 10, bytes(range(255)), b'\xff' * 255)
    nlri = Flow.make_flow(AFI.ipv4, SAFI.flow_ip)
    assert nlri.add(component)
    wire = nlri.pack_nlri(Negotiated.UNSET)
    assert wire[:7] == bytes.fromhex('f203 0e 12000aff')
    decoded, remaining = Flow.unpack_nlri(
        AFI.ipv4, SAFI.flow_ip, bytes(wire) + b'next', Action.ANNOUNCE, False, Negotiated.UNSET
    )
    assert remaining == b'next'
    assert str(decoded) == str(nlri)


@pytest.mark.parametrize('component', ['0e120000020058ff', '0e220000020058ffff', '0e12000000', '0e1200000200580000'])
def test_bad_wire_component_invalidates_the_entire_nlri(component: str) -> None:
    payload = bytes.fromhex('038111' + component)
    decoded, remaining = Flow.unpack_nlri(
        AFI.ipv4, SAFI.flow_ip, bytes([len(payload)]) + payload, Action.ANNOUNCE, False, Negotiated.UNSET
    )
    assert decoded is NLRI.INVALID
    assert remaining == b''


@pytest.mark.parametrize(
    'section, match',
    [
        ('ipv4', f'{MATCH} {MATCH}'),
        ('ipv6', MATCH),
        ('ipv4', 'packet-content ipv4 udp-payload 0 0x0058 0xff'),
        ('ipv4', 'packet-content ipv4 udp-payload 0 0x0058 0x0000'),
    ],
)
def test_invalid_configuration_is_rejected(section: str, match: str) -> None:
    with pytest.raises(ConfigError):
        read_command(section, f'flow {match} discard', True)


@pytest.mark.parametrize('match', ['', MATCH])
def test_redirect_to_ip_encodes_an_explicit_next_hop(match: str) -> None:
    api = API(Mock())
    for keyword in ('redirect', 'redirect-to-nexthop-ietf'):
        command = f'flow route destination 192.0.2.7/32 {match} {keyword} 198.51.100.2'
        (route,) = api.api_flow(f'announce {command}')
        community = route.attributes[Attribute.CODE.EXTENDED_COMMUNITY].communities[0]
        assert community.pack() == bytes.fromhex('01 0c c6 33 64 02 00 00')
        (withdrawn,) = api.api_flow(f'withdraw {command}')
        assert withdrawn.nlri.index() == route.nlri.index()
