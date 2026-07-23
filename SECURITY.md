# Security Policy

This repository is a fork of [pyca/cryptography](https://github.com/pyca/cryptography).
It does **not** publish releases, wheels, or packages anywhere. If you obtained
`cryptography` from PyPI or a distribution, it did not come from this fork.

## Reporting a vulnerability in the cryptography library

Vulnerabilities in the library itself should be reported **upstream**, following
the upstream security policy: https://cryptography.io/en/latest/security/
(report privately via https://github.com/pyca/cryptography/security/advisories/new —
not in a public issue tracker).

## Reporting an issue specific to this fork

For issues that exist only in this fork (for example, its CI configuration or
repository setup), please open a private security advisory on this repository:
https://github.com/duksh/cryptography/security/advisories/new

## Supported versions

This fork tracks the upstream `main` branch and ships nothing; there are no
supported release versions here. See the upstream policy for supported versions
of the actual library.
