import logging

from odoo import _, api, fields, models, modules

from ..tools.ip_lookup import lookup

_logger = logging.getLogger(__name__)

KIND_LABELS = {
    'fixed': 'probably a fixed IP address',
    'dynamic': 'probably a dynamic IP address',
    'private': 'a private network address',
    'unknown': 'fixed or dynamic unknown',
}


class LoginRefusedAttempt(models.Model):
    _name = 'login.refused.attempt'
    _description = 'Refused Login'
    _order = 'last_attempt desc'
    _rec_name = 'ip'

    user_id = fields.Many2one(
        'res.users',
        required=True,
        ondelete='cascade',
        index=True,
    )
    ip = fields.Char(string='IP Address', required=True)
    attempt_count = fields.Integer(string='Attempts', default=1)
    first_attempt = fields.Datetime(default=fields.Datetime.now)
    last_attempt = fields.Datetime(default=fields.Datetime.now)
    lookup_done = fields.Boolean()
    host_name = fields.Char(help='Reverse DNS name of the address.')
    owner = fields.Char(help='Owner of the network, from the internet registry.')
    network = fields.Char(help='Network range the address belongs to.')
    country_id = fields.Many2one('res.country')
    city = fields.Char()
    kind = fields.Selection(
        [
            ('fixed', 'Probably fixed'),
            ('dynamic', 'Probably dynamic'),
            ('private', 'Private network'),
            ('unknown', 'Unknown'),
        ],
        string='Fixed/Dynamic',
        help='A guess from the host name: providers often put "static" or '
        '"dyn" in it. A dynamic address can change any time; for such a place '
        'use a host name kept up to date (dynamic DNS) instead.',
    )

    _user_ip_unique = models.Constraint(
        'UNIQUE(user_id, ip)',
        'A refused address is kept once per user.',
    )

    @api.model
    def _record_refusal(self, uid, client_ip):
        """Store a refused login, in its own transaction.

        The transaction of the login itself is rolled back.
        """
        try:
            with self.env.registry.cursor() as cr:
                self.env(cr=cr, su=True)['login.refused.attempt']._upsert(
                    uid,
                    client_ip,
                )
        except Exception:
            # never let the bookkeeping hide the refusal itself
            _logger.exception('Login restriction: cannot store refused login')

    @api.model
    def _upsert(self, uid, client_ip):
        attempt = self.search([('user_id', '=', uid), ('ip', '=', client_ip)])
        if attempt:
            attempt.write(
                {
                    'attempt_count': attempt.attempt_count + 1,
                    'last_attempt': fields.Datetime.now(),
                },
            )
            return
        self.create({'user_id': uid, 'ip': client_ip})
        self.env.ref('auth_ip_restriction.ir_cron_login_refused_lookup')._trigger()

    @api.model
    def _cron_lookup(self, limit=20):
        attempts = self.search([('lookup_done', '=', False)], limit=limit)
        countries = self.env['res.country']
        for attempt in attempts:
            info = lookup(attempt.ip)
            country = (
                countries.search([('code', '=', info['country_code'])], limit=1)
                if info['country_code']
                else countries
            )
            attempt.write(
                {
                    'lookup_done': True,
                    'host_name': info['host_name'],
                    'owner': info['owner'],
                    'network': info['network'],
                    'country_id': country.id,
                    'city': info['city'],
                    'kind': info['kind'],
                },
            )
            if not modules.module.current_test:
                self.env.cr.commit()  # keep finished lookups if a later one hangs

    def action_lookup(self):
        self.lookup_done = False
        self._cron_lookup(limit=len(self))
        return {'type': 'ir.actions.client', 'tag': 'soft_reload'}

    def _suggested_name(self):
        self.ensure_one()
        place = ', '.join(part for part in (self.city, self.country_id.name) if part)
        owner = (self.owner or '').split(' - ')[0]
        return ' - '.join(part for part in (owner, place) if part) or self.ip

    def _suggested_comment(self):
        self.ensure_one()
        parts = [
            _(
                'Added after a refused login of %(user)s on %(date)s',
                user=self.user_id.name,
                date=fields.Datetime.to_string(
                    fields.Datetime.context_timestamp(self, self.last_attempt),
                ),
            ),
            KIND_LABELS.get(self.kind or 'unknown'),
            self.host_name,
            self.network and _('network %s', self.network),
        ]
        return '; '.join(part for part in parts if part)

    def action_add_address(self):
        addresses = self.env['login.allowed.address']
        for attempt in self:
            address = addresses.with_context(active_test=False).search(
                [('address', '=', attempt.ip)],
                limit=1,
            ) or addresses.create(
                {
                    'name': attempt._suggested_name(),
                    'address': attempt.ip,
                    'comment': attempt._suggested_comment(),
                },
            )
            address.write({'active': True, 'user_ids': [(4, attempt.user_id.id)]})
        self.unlink()
        return {'type': 'ir.actions.client', 'tag': 'soft_reload'}

    def action_dismiss(self):
        self.unlink()
        return {'type': 'ir.actions.client', 'tag': 'soft_reload'}
