import logging

from odoo import _, api, fields, models, tools
from odoo.exceptions import AccessDenied
from odoo.http import request

from ..tools.ip_match import ip_allowed

_logger = logging.getLogger(__name__)


class ResUsers(models.Model):
    _inherit = 'res.users'

    login_allowed_address_ids = fields.Many2many(
        'login.allowed.address',
        'login_allowed_address_res_users_rel',
        'user_id',
        'address_id',
        string='Allowed Login Addresses',
        groups='base.group_erp_manager',
        help='When set, the user can only log in from one of these addresses. '
        'Leave empty to allow every address.',
    )
    login_refused_attempt_ids = fields.One2many(
        'login.refused.attempt',
        'user_id',
        string='Refused Logins',
        groups='base.group_erp_manager',
    )

    @api.model
    @tools.ormcache('uid')
    def _get_login_allowed_addresses(self, uid):
        user = self.sudo().browse(uid)
        return tuple(user.login_allowed_address_ids.mapped('address'))

    @api.model
    def _get_login_client_ip(self):
        # None outside a web request: the old /xmlrpc and /jsonrpc endpoints
        # run without one, so restricted users are refused there
        return request.httprequest.remote_addr if request else None

    @api.model
    def _login_ip_allowed(self, uid, client_ip):
        """Return whether uid may log in from client_ip (None: refused)."""
        addresses = self._get_login_allowed_addresses(uid)
        return not addresses or ip_allowed(client_ip, addresses)

    @api.model
    def _check_login_ip(self, uid):
        client_ip = self._get_login_client_ip()
        if self._login_ip_allowed(uid, client_ip):
            return
        if client_ip:
            self.env['login.refused.attempt']._record_refusal(uid, client_ip)
        client_ip = client_ip or _('unknown')
        _logger.warning(
            'Login restriction: user id %s refused from IP %s',
            uid,
            client_ip,
        )
        raise AccessDenied(
            _('Login from IP address %s is not allowed for this user.', client_ip),
        )

    def _check_credentials(self, credential, env):
        auth_info = super()._check_credentials(credential, env)
        self._check_login_ip(self.env.uid)
        return auth_info

    @api.model
    def _check_uid_passwd(self, uid, passwd):
        # the parent result is cached per uid and password, the IP is not
        super()._check_uid_passwd(uid, passwd)
        self._check_login_ip(uid)

    def write(self, vals):
        result = super().write(vals)
        if 'login_allowed_address_ids' in vals:
            self.env.registry.clear_cache()
        return result
