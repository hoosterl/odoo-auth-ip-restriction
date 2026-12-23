from odoo.tests import BaseCase, tagged

from ..tools.ip_lookup import guess_kind, parse_rdap

RIPE_ANSWER = {
    'name': 'EXAMPLE-NET',
    'country': 'BE',
    'startAddress': '198.51.100.0',
    'endAddress': '198.51.101.127',
    'remarks': [{'description': ['Example Business Internet', 'Example City']}],
    'entities': [
        {
            'roles': ['registrant'],
            'vcardArray': ['vcard', [['fn', {}, 'text', 'EXAMPLE-REG']]],
        },
    ],
}


@tagged('-at_install', 'post_install')
class TestIpLookup(BaseCase):
    def test_guess_kind(self):
        self.assertEqual(guess_kind('host-203-0-113-8.static.example.net'), 'fixed')
        self.assertEqual(guess_kind('c0a80001.access.example.net'), 'dynamic')
        self.assertEqual(guess_kind('ip-1-2-3-4.dyn.example.net'), 'dynamic')
        self.assertEqual(guess_kind('mail.example.com'), 'unknown')
        self.assertEqual(guess_kind(''), 'unknown')

    def test_parse_rdap(self):
        info = parse_rdap(RIPE_ANSWER)
        self.assertEqual(info['owner'], 'EXAMPLE-NET - Example Business Internet')
        self.assertEqual(info['network'], '198.51.100.0/24, 198.51.101.0/25')
        self.assertEqual(info['country_code'], 'BE')

    def test_parse_rdap_registrant_only(self):
        data = {'entities': RIPE_ANSWER['entities']}
        self.assertEqual(parse_rdap(data)['owner'], 'EXAMPLE-REG')
        self.assertEqual(parse_rdap(data)['network'], '')
