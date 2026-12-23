from odoo.tests import BaseCase, tagged

from ..tools.ip_match import address_warning, ip_allowed, parse_address


def fake_resolver(name):
    return {
        'office.example.com': {parse_address('203.0.113.84')[1][0]},
    }.get(name, set())


@tagged('-at_install', 'post_install')
class TestIpMatch(BaseCase):
    def test_parse_address(self):
        self.assertEqual(parse_address(' 203.0.113.84 ')[0], 'network')
        self.assertEqual(parse_address('203.0.113.0/28')[0], 'network')
        self.assertEqual(parse_address('2001:db8::/32')[0], 'network')
        self.assertEqual(
            parse_address('Office.Example.com'),
            ('host', 'office.example.com'),
        )
        for bad in ('', '203.0.113', 'not an address', '*.example.com'):
            with self.assertRaises(ValueError):
                parse_address(bad)

    def test_single_ip_and_range(self):
        self.assertTrue(ip_allowed('203.0.113.84', ['203.0.113.84']))
        self.assertFalse(ip_allowed('203.0.113.85', ['203.0.113.84']))
        self.assertTrue(ip_allowed('203.0.113.14', ['203.0.113.0/28']))
        self.assertFalse(ip_allowed('203.0.113.16', ['203.0.113.0/28']))
        self.assertTrue(ip_allowed('::ffff:203.0.113.84', ['203.0.113.84']))
        self.assertTrue(ip_allowed('2001:db8::5', ['2001:db8::/32']))
        self.assertFalse(ip_allowed('203.0.113.84', ['2001:db8::/32']))

    def test_host_name(self):
        addresses = ['office.example.com']
        self.assertTrue(ip_allowed('203.0.113.84', addresses, fake_resolver))
        self.assertFalse(ip_allowed('1.2.3.4', addresses, fake_resolver))
        self.assertFalse(ip_allowed('1.2.3.4', ['unknown.example.com'], fake_resolver))

    def test_bad_input(self):
        self.assertFalse(ip_allowed('', ['203.0.113.84']))
        self.assertFalse(ip_allowed(None, ['203.0.113.84']))
        self.assertFalse(ip_allowed('203.0.113.84', ['garbage!']))

    def test_address_warning(self):
        for private in (
            '192.168.15.44',
            '10.0.0.0/8',
            '172.18.0.1',
            '127.0.0.1',
            'fe80::1',
            'fd00::/8',
            '::ffff:192.168.1.1',
        ):
            self.assertEqual(address_warning(private), 'private', private)
        for broad in ('0.0.0.0/0', '198.0.0.0/8', '2001::/16', '::/0'):
            self.assertEqual(address_warning(broad), 'broad', broad)
        for fine in (
            '203.0.113.84',
            '203.0.113.0/28',
            '198.51.0.0/16',
            '2001:db8::/32',
            'office.example.com',
            'garbage!',
        ):
            self.assertEqual(address_warning(fine), '', fine)
