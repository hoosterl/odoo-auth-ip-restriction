from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

from ..tools.ip_match import address_warning, is_valid_address


class LoginAllowedAddress(models.Model):
    _name = 'login.allowed.address'
    _description = 'Allowed Login Address'
    _order = 'name, address'

    name = fields.Char(
        string='Description',
        required=True,
        help='Where this address is, e.g. "Main office".',
    )
    address = fields.Char(
        required=True,
        help='A public IP address (203.0.113.84), a range (203.0.113.0/28) or a '
        'host name (office.example.com) that is looked up in DNS.',
    )
    comment = fields.Char(
        help='Anything worth knowing about this address, e.g. which line or '
        'provider it belongs to.',
    )
    active = fields.Boolean(default=True)
    warning = fields.Selection(
        [
            ('private', 'Private network address'),
            ('broad', 'Very broad range'),
        ],
        string='Check',
        compute='_compute_warning',
        help='Private: only matches when Odoo is reached from inside that '
        'network. Never use the address of a reverse proxy or Docker gateway: '
        'every login seems to come from there, so it allows everybody. '
        'Broad: the range lets in a large part of the internet.',
    )
    user_ids = fields.Many2many(
        'res.users',
        'login_allowed_address_res_users_rel',
        'address_id',
        'user_id',
        string='Users',
        context={'active_test': False},
        help='Users that may log in from this address.',
    )

    @api.depends('address')
    def _compute_warning(self):
        for record in self:
            record.warning = address_warning(record.address) or False

    @api.onchange('address')
    def _onchange_address_warning(self):
        warning = address_warning(self.address)
        if warning == 'private':
            message = _(
                '%s is a private network address. It only matches when Odoo is '
                'reached from inside that network, not when users come over '
                'the internet.\n\nNever add the address of a reverse proxy or '
                'Docker gateway: if every login seems to come from there, this '
                'allows everybody from everywhere.',
                self.address,
            )
        elif warning == 'broad':
            message = _(
                '%s is a very broad range: it lets in a large part of the '
                'internet. Use the public address of the site, a small range '
                'or a host name instead.',
                self.address,
            )
        else:
            return None
        return {'warning': {'title': _('Check this address'), 'message': message}}

    @api.constrains('address')
    def _check_address(self):
        for record in self:
            if not is_valid_address(record.address):
                raise ValidationError(
                    _(
                        'Address "%(address)s" is no IP address, range or host name.',
                        address=record.address,
                    ),
                )

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if vals.get('address'):
                vals['address'] = vals['address'].strip().lower()
        records = super().create(vals_list)
        self.env.registry.clear_cache()
        return records

    def write(self, vals):
        if vals.get('address'):
            vals['address'] = vals['address'].strip().lower()
        result = super().write(vals)
        self.env.registry.clear_cache()
        return result

    def unlink(self):
        result = super().unlink()
        self.env.registry.clear_cache()
        return result
