# Changelog

All notable changes to this module will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this module adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 19.0.1.0.0 - 2026-12-22

### Added

- Allowed login addresses: IP addresses, ranges and host names looked up in
  DNS, each with a description and a comment
- Per user restriction on the user form; users without addresses stay free
- Check on every kind of login, with the refused IP address in the message
- Open sessions used from another address are closed
- Refused logins per user and address, with host name, network owner and
  range, country, city and a fixed/dynamic guess; Add makes it an allowed
  address for that user in one click
- Warning for private or local addresses and very broad ranges, shown when
  entered and in the lists; Add asks for confirmation for a private address
- Managed by the Access Rights group
