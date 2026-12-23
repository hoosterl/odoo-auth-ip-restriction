import re
from datetime import datetime, timedelta
from unittest.mock import patch

from odoo.exceptions import ValidationError
from odoo.tests import HttpCase, new_test_user, tagged

PASSWORD = 'Restrict-Test-2026!'


@tagged('-at_install', 'post_install')
class TestLoginRestriction(HttpCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        address = cls.env['login.allowed.address']
        # the test server sees every request from 127.0.0.1
        cls.local = address.create({'name': 'Test server', 'address': '127.0.0.1'})
        cls.office = address.create({'name': 'Office', 'address': '192.0.2.0/24'})
        cls.free_user = new_test_user(cls.env, 'ipr_free', password=PASSWORD)
        cls.local_user = new_test_user(cls.env, 'ipr_local', password=PASSWORD)
        cls.office_user = new_test_user(cls.env, 'ipr_office', password=PASSWORD)
        cls.local_user.login_allowed_address_ids = cls.local
        cls.office_user.login_allowed_address_ids = cls.office

    def _rpc_login(self, login):
        self.cr.flush()
        return self.xmlrpc_common.authenticate(self.env.cr.dbname, login, PASSWORD, {})

    def test_xmlrpc_login(self):
        # no client address on /xmlrpc: only unrestricted users get in
        self.assertEqual(self._rpc_login('ipr_free'), self.free_user.id)
        self.assertFalse(self._rpc_login('ipr_local'))
        self.assertFalse(self._rpc_login('ipr_office'))

    def _json2_call(self, user):
        key = (
            self.env['res.users.apikeys']
            .with_user(user)
            ._generate(
                scope='rpc',
                name='test',
                expiration_date=datetime.now() + timedelta(days=1),
            )
        )
        self.cr.flush()
        return self.url_open(
            '/json/2/res.users/context_get',
            data='{}',
            headers={
                'Content-Type': 'application/json',
                'Authorization': f'Bearer {key}',
                'X-Odoo-Database': self.env.cr.dbname,
            },
        )

    def test_api_key(self):
        self.assertEqual(self._json2_call(self.local_user).status_code, 200)
        response = self._json2_call(self.office_user)
        self.assertNotEqual(response.status_code, 200)
        self.assertIn('127.0.0.1', response.text)

    def _web_login(self, login):
        page = self.url_open('/web/login').text
        csrf_token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        return self.url_open(
            '/web/login',
            data={'login': login, 'password': PASSWORD, 'csrf_token': csrf_token},
        )

    def test_web_login_shows_ip(self):
        response = self._web_login('ipr_office')
        self.assertIn('127.0.0.1', response.text)
        self.assertIn('is not allowed for this user', response.text)

    def test_open_session_closed_elsewhere(self):
        self.authenticate('ipr_free', PASSWORD)
        response = self.url_open('/web', allow_redirects=False)
        self.assertEqual(response.status_code, 200)

        # restricted while logged in, e.g. a session taken home
        self.free_user.login_allowed_address_ids = self.office
        response = self.url_open('/web', allow_redirects=False)
        self.assertEqual(response.status_code, 303)
        self.assertIn('/web/login', response.headers['Location'])

    def test_address_validation(self):
        with self.assertRaises(ValidationError):
            self.env['login.allowed.address'].create(
                {'name': 'Wildcard', 'address': '*.example.com'},
            )
        host = self.env['login.allowed.address'].create(
            {'name': 'Office', 'address': ' Office.Example.com '},
        )
        self.assertEqual(host.address, 'office.example.com')

    def test_refused_login_suggests_address(self):
        self.local.unlink()  # 127.0.0.1 is new here, see test_add_existing_address
        self._web_login('ipr_office')
        self._web_login('ipr_office')
        attempt = self.env['login.refused.attempt'].search(
            [('user_id', '=', self.office_user.id)],
        )
        self.assertEqual(attempt.ip, '127.0.0.1')
        self.assertEqual(attempt.attempt_count, 2)
        self.assertFalse(attempt.lookup_done)

        info = {
            'host_name': 'host-203-0-113-8.static.example.net',
            'owner': 'EXAMPLE-NET - Example Business Internet',
            'network': '198.51.100.0/24',
            'country_code': 'BE',
            'city': 'Brussels',
            'kind': 'fixed',
        }
        target = 'odoo.addons.auth_ip_restriction.models.login_refused_attempt.lookup'
        with patch(target, return_value=info):
            self.env['login.refused.attempt']._cron_lookup()
        self.assertTrue(attempt.lookup_done)
        self.assertEqual(attempt.country_id, self.env.ref('base.be'))
        self.assertEqual(attempt.kind, 'fixed')

        attempt.action_add_address()
        self.assertFalse(attempt.exists())
        added = self.office_user.login_allowed_address_ids - self.office
        self.assertEqual(added.address, '127.0.0.1')
        self.assertEqual(added.name, 'EXAMPLE-NET - Brussels, Belgium')
        self.assertIn('probably a fixed IP address', added.comment)
        self.assertIn('host-203-0-113-8.static.example.net', added.comment)
        # and now the login works
        self.assertEqual(self._rpc_login('ipr_free'), self.free_user.id)
        response = self._web_login('ipr_office')
        self.assertNotIn('is not allowed for this user', response.text)

    def test_add_existing_address(self):
        self._web_login('ipr_office')
        attempt = self.env['login.refused.attempt'].search(
            [('user_id', '=', self.office_user.id)],
        )
        attempt.action_add_address()
        self.assertIn(self.local, self.office_user.login_allowed_address_ids)

    def test_private_address_warning(self):
        address = self.env['login.allowed.address'].new(
            {'name': 'LAN', 'address': '192.168.15.44'},
        )
        self.assertEqual(address.warning, 'private')
        result = address._onchange_address_warning()
        self.assertIn('192.168.15.44', result['warning']['message'])
        self.assertIn('reverse proxy', result['warning']['message'])
        address.address = '0.0.0.0/0'
        self.assertEqual(address.warning, 'broad')
        address.address = 'office.example.com'
        self.assertFalse(address.warning)
        self.assertIsNone(address._onchange_address_warning())
