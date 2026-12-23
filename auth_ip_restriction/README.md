# Login Restriction by IP Address

Lets chosen users log in only from given public IP addresses, for example
people who are supposed to work on premises only. Users without allowed
addresses are not restricted.

## Configuration

1. Settings > Users & Companies > **Allowed Login Addresses**: add the places
   users may log in from, each with a description and an optional comment.
   An address is one of:
   - a public IP address: `203.0.113.84`
   - a range: `203.0.113.0/28`
   - a host name, looked up in DNS: `office.example.com`. This keeps
     working when the IP address behind the name changes (lookups are kept for
     5 minutes).
2. On the user form, tab **Login Restriction**, add the addresses the user may
   log in from. Leave it empty for no restriction.

Wildcards such as `*.example.com` are not possible: list each host name.

A private or local address (such as `192.168.15.44`) and a very broad range
(such as `0.0.0.0/0`) get a warning when entered and are shown in orange with a
note in the **Check** column. A private address only matches when Odoo is
reached from inside that network, not when users come over the internet. Never
add the address of a reverse proxy or Docker gateway: when every login seems to
come from there, it allows everybody from everywhere.

Everything is managed by the people who may edit users (Access Rights group,
which administrators have too).

## Refused logins

Every login refused because of its address is kept, once per user and address,
with the first and last attempt and the number of attempts. They are shown on
the user form (tab **Login Restriction**) and under Settings > Users &
Companies > **Refused Logins**. Shortly after a new one, a scheduled action
looks up:

- the host name (reverse DNS)
- the owner and network range of the address, from the internet registries
  (RDAP, e.g. RIPE for Belgium)
- country and city, from Odoo's GeoIP database
- a guess whether the address is fixed or dynamic, from words like "static"
  or "dyn" in the host name

**Add** allows the user from that address: it makes an allowed address with a
description (owner, city, country) and a comment (date of the refused login,
fixed or dynamic, host name, network), or reuses one with the same address.
**Add** asks for confirmation first when the refused address is a private
network address. **Dismiss** removes the line.

A dynamic address can change any time. For a place with a dynamic address,
prefer a host name kept up to date by dynamic DNS over the IP address itself.

## How it works

- The check runs after a correct password, for the web login, the mobile app
  and API keys on `/json/2`. A refused login shows the
  address it came from, e.g. "Login from IP address 1.2.3.4 is not allowed for
  this user.", and is logged on the server.
- The old `/xmlrpc` and `/jsonrpc` endpoints (deprecated in Odoo 19) do not
  tell Odoo the client address, so restricted users are always refused there.
  Use `/json/2` with an API key instead, or leave such a user unrestricted.
- An open session used from an address that is not allowed (a laptop taken
  home) is closed on the next request; the user lands on the login page.

## Requirements

The client address is the one Odoo sees. Behind a reverse proxy, Odoo must run
with `proxy_mode = True` and the proxy must send `X-Forwarded-For` and
`X-Forwarded-Host`; otherwise every request seems to come from the proxy.

Do not restrict the administrator to an address you might not be at: you can
lock yourself out.
