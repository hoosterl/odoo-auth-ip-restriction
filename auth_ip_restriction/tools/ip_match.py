"""Matching a client IP address against allowed addresses (pure Python).

An allowed address is one of:

- a single IP address: ``203.0.113.84`` or ``2001:db8::1``
- a range in CIDR notation: ``203.0.113.0/28``
- a host name, looked up in DNS: ``office.example.com``
"""

import ipaddress
import logging
import re
import socket
import threading
import time

_logger = logging.getLogger(__name__)

HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$',
    re.IGNORECASE,
)

DNS_TTL = 300  # seconds a host name lookup is kept
DNS_FAIL_TTL = 60  # seconds a failed lookup is kept

_dns_cache = {}
_dns_lock = threading.Lock()


def normalize_ip(value):
    """Return the client address as an ip_address, IPv4-mapped IPv6 unwrapped."""
    try:
        ip = ipaddress.ip_address((value or '').strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def parse_address(value):
    """Return ('network', ip_network) or ('host', name); raise ValueError."""
    value = (value or '').strip().lower()
    if not value:
        raise ValueError('empty address')
    try:
        return 'network', ipaddress.ip_network(value, strict=False)
    except ValueError:
        pass
    if HOSTNAME_RE.match(value):
        return 'host', value
    raise ValueError(f'{value!r} is no IP address, range or host name')


def is_valid_address(value):
    """Return whether value is an IP address, range or host name."""
    try:
        parse_address(value)
    except ValueError:
        return False
    return True


def resolve_host(name, now=None):
    """Return the IP addresses a host name points to, cached for DNS_TTL."""
    now = time.monotonic() if now is None else now
    with _dns_lock:
        cached = _dns_cache.get(name)
        if cached and cached[0] > now:
            return cached[1]
    try:
        infos = socket.getaddrinfo(name, None)
        ips = frozenset(normalize_ip(info[4][0]) for info in infos) - {None}
        ttl = DNS_TTL
    except OSError as error:
        _logger.warning('Login restriction: cannot resolve %s: %s', name, error)
        ips = frozenset()
        ttl = DNS_FAIL_TTL
    with _dns_lock:
        _dns_cache[name] = (now + ttl, ips)
    return ips


def ip_allowed(client_ip, addresses, resolver=resolve_host):
    """Return True if client_ip matches one of the allowed addresses."""
    ip = normalize_ip(client_ip)
    if ip is None:
        return False
    for address in addresses:
        try:
            kind, value = parse_address(address)
        except ValueError:
            continue
        if kind == 'network':
            if ip.version == value.version and ip in value:
                return True
        elif ip in resolver(value):
            return True
    return False
