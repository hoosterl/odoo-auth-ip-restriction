import logging

from odoo import api, models
from odoo.http import request

_logger = logging.getLogger(__name__)


class IrHttp(models.AbstractModel):
    _inherit = 'ir.http'

    @classmethod
    def _authenticate_explicit(cls, auth):
        users = request.env['res.users']
        uid = request.session.uid
        client_ip = users._get_login_client_ip()
        if uid is not None and not users._login_ip_allowed(uid, client_ip):
            # a session opened at an allowed address, used from elsewhere:
            # close it, the user lands on the login page
            _logger.warning(
                'Login restriction: session of user id %s closed, IP %s',
                uid,
                client_ip,
            )
            if client_ip:
                request.env['login.refused.attempt']._record_refusal(uid, client_ip)
            request.session.logout(keep_db=True)
            request.env = api.Environment(
                request.env.cr,
                None,
                request.session.context,
            )
        result = super()._authenticate_explicit(auth)
        if auth == 'bearer' and request.env.uid:
            # API key on /json/2: no password check and no session
            request.env['res.users']._check_login_ip(request.env.uid)
        return result
