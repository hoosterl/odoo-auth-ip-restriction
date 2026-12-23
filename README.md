# Odoo: Login Restriction by IP Address

An Odoo 19 module that lets chosen users log in only from given public IP
addresses, ranges or DNS host names. It is meant for accounts that should only
be used on premises, such as a shared shop or warehouse account. Users without
allowed addresses are not restricted.

- Allowed addresses: a single IP (`203.0.113.10`), a CIDR range
  (`203.0.113.0/28`) or a host name looked up in DNS (`office.example.com`),
  which also covers sites with a dynamic IP behind dynamic DNS
- Checked after a correct password for the web login, the mobile app and API
  keys on `/json/2`. The refusal message shows the IP address Odoo saw, so you
  know what to add.
- An open session used from an address that is not allowed is closed
- A warning for private or local addresses (they only match when Odoo is
  reached from inside that network, and the address of a reverse proxy would
  let everybody in) and for very broad ranges such as `0.0.0.0/0`
- Refused logins are kept per user and address, with reverse DNS, network owner
  and range (RDAP), country and city (Odoo's GeoIP database) and a
  fixed/dynamic guess. One click on **Add** allows the address for that user.

See [auth_ip_restriction/README.md](auth_ip_restriction/README.md) for
configuration and details.

## Installation

1. Put the `auth_ip_restriction` folder in your addons path.
2. Install **Login Restriction by IP Address** from Apps.
3. Behind a reverse proxy, run Odoo with `proxy_mode = True` and let the proxy
   send `X-Forwarded-For` and `X-Forwarded-Host`; otherwise every login seems
   to come from the proxy.

It depends on `base` only. The owner lookup needs outgoing HTTPS to
`rdap.org`; city and country need the GeoLite2 database Odoo uses for GeoIP.
Both are optional: without them those fields stay empty.

## Tests

```shell
odoo-bin -d <test db> -i auth_ip_restriction --test-enable \
    --test-tags /auth_ip_restriction --stop-after-init
```

## License

[LGPL-3](LICENSE) (the GNU Lesser General Public License, version 3, which
builds on the [GNU GPL version 3](COPYING)).
