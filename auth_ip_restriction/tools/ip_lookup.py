"""Information about an IP address, to judge a refused login.

- reverse DNS: the host name the provider gave the address
- RDAP (the public registry of the regional internet registries): owner and
  network range
- the GeoLite2 database Odoo uses for GeoIP: country and city
- a guess whether the address is fixed or dynamic, from the host name
"""

import ipaddress
import logging
import re
import socket

import requests

from odoo.http import GeoIP

_logger = logging.getLogger(__name__)

RDAP_URL = 'https://rdap.org/ip/{ip}'
RDAP_TIMEOUT = 10

FIXED_WORDS = {'static', 'fixed', 'fix', 'stat', 'business', 'biz'}
DYNAMIC_WORDS = {
    'access',
    'adsl',
    'broadband',
    'cable',
    'cgnat',
    'cpe',
    'dhcp',
    'dial',
    'dialup',
    'dsl',
    'dyn',
    'dynamic',
    'dynip',
    'lte',
    'mobile',
    'pool',
    'ppp',
    'pppoe',
    'residential',
    'vdsl',
}


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ''


def guess_kind(host_name):
    """Return 'fixed', 'dynamic' or 'unknown' from words in the host name."""
    words = set(re.split(r'[.\-_\d]+', (host_name or '').lower())) - {''}
    if words & FIXED_WORDS:
        return 'fixed'
    if words & DYNAMIC_WORDS:
        return 'dynamic'
    return 'unknown'


def _vcard_name(entity):
    for item in (entity.get('vcardArray') or [None, []])[1]:
        if item and item[0] == 'fn':
            return item[3]
    return ''


def parse_rdap(data):
    """Return owner, network range and country code from an RDAP answer."""
    owner_parts = []
    for remark in data.get('remarks') or []:
        description = [line for line in remark.get('description') or [] if line]
        if description:
            owner_parts.append(description[0])
            break
    if data.get('name'):
        owner_parts.insert(0, data['name'])
    if not owner_parts:
        owner_parts = [
            _vcard_name(entity)
            for entity in data.get('entities') or []
            if 'registrant' in (entity.get('roles') or [])
        ]
    start, end = data.get('startAddress'), data.get('endAddress')
    network = ''
    if start and end:
        try:
            nets = list(
                ipaddress.summarize_address_range(
                    ipaddress.ip_address(start),
                    ipaddress.ip_address(end),
                ),
            )
            network = ', '.join(str(net) for net in nets)
        except (TypeError, ValueError):
            network = f'{start} - {end}'
    return {
        'owner': ' - '.join(part for part in owner_parts if part),
        'network': network,
        'country_code': (data.get('country') or '').upper(),
    }


def rdap_lookup(ip):
    try:
        response = requests.get(
            RDAP_URL.format(ip=ip),
            timeout=RDAP_TIMEOUT,
            headers={'Accept': 'application/rdap+json'},
        )
        response.raise_for_status()
        return parse_rdap(response.json())
    except (requests.RequestException, ValueError) as error:
        _logger.info('Login restriction: no RDAP answer for %s: %s', ip, error)
        return {'owner': '', 'network': '', 'country_code': ''}


def geoip_lookup(ip):
    """Return country code and city from Odoo's GeoIP database, if present."""
    geo = GeoIP(ip)
    return {
        'country_code': geo['country_code'] or '',
        'city': geo['city'] or '',
    }


def lookup(ip):
    """Return everything known about a public IP address."""
    host_name = reverse_dns(ip) if is_public(ip) else ''
    rdap = rdap_lookup(ip) if is_public(ip) else {}
    geo = geoip_lookup(ip) if is_public(ip) else {}
    return {
        'host_name': host_name,
        'owner': rdap.get('owner', ''),
        'network': rdap.get('network', ''),
        'country_code': geo.get('country_code') or rdap.get('country_code', ''),
        'city': geo.get('city', ''),
        'kind': guess_kind(host_name) if is_public(ip) else 'private',
    }
