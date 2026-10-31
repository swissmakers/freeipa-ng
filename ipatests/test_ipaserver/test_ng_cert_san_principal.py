#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Realm-less principal names in a CSR subject alt name.

Tracking requests that older installers created for the RA agent
certificate carry ``template_principal=host/<fqdn>`` without a realm.
certmonger copies that name into the renewal CSR, and ``cert_request``
compared it against ``host/<fqdn>@REALM`` and refused the renewal, so the
RA certificate expired (found on a copy of a 4.13.4 production server).
A realm-less name belongs to the server's realm.
"""

from ipapython import kerberos
from ipaserver.plugins import cert as cert_plugin

REALM = 'EXAMPLE.TEST'
HOST = kerberos.Principal('host/ipa.example.test@EXAMPLE.TEST')


def matches(name, default_realm=REALM):
    return cert_plugin._principal_name_matches_principal(
        name, {'krbprincipalname': [HOST]}, default_realm=default_realm)


def test_realmless_name_matches_in_default_realm():
    assert matches('host/ipa.example.test')


def test_explicit_realm_still_matches():
    assert matches('host/ipa.example.test@EXAMPLE.TEST')


def test_explicit_other_realm_does_not_match():
    assert not matches('host/ipa.example.test@OTHER.TEST')


def test_other_principal_does_not_match():
    assert not matches('host/other.example.test')


def test_without_default_realm_keeps_old_behaviour():
    assert not matches('host/ipa.example.test', default_realm=None)
