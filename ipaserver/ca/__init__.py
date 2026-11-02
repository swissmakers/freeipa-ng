#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Native, Dogtag-compatible certificate authority for freeipa-ng.

The package implements the CA, KRA, OCSP, CRL and ACME services that replace
Dogtag PKI (``pki-ca``, ``pki-kra``, ``pki-acme``) under the FreeIPA
framework. It is wire compatible with Dogtag 11.9 (REST v2/v1, legacy
servlets, ACME, Custodia key formats) and data compatible with the
``o=ipaca`` LDAP tree written by Dogtag.

The service overview is ``doc/ng/ca-design.md``; architectural decisions are
in ``doc/ng/adr-0001-architecture.md``.

Importing this package or any of its modules has no side effects: no LDAP
connection is opened, no token is initialised and no file is touched until
a service is used through :mod:`ipaserver.ca.runtime`.
"""

__version__ = '5.0.0'

__all__ = ['__version__']
