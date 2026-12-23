{
    'name': 'Login Restriction by IP Address',
    'summary': 'Allow chosen users to log in only from given public IP addresses, '
    'ranges or host names',
    'version': '19.0.1.0.0',
    'category': 'Hidden/Tools',
    'author': 'Henk Oosterlinck',
    'website': 'https://github.com/hoosterl/odoo-auth-ip-restriction',
    'depends': ['base'],
    'data': [
        'security/ir.model.access.csv',
        'data/ir_cron.xml',
        'views/login_allowed_address_views.xml',
        'views/login_refused_attempt_views.xml',
        'views/res_users_views.xml',
    ],
    'license': 'LGPL-3',
    'installable': True,
}
