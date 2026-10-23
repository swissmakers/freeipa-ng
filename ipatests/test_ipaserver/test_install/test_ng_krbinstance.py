#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""KDC (PKINIT) certificate issuance of ``ipaserver.install.krbinstance``.

The KDC certificate is on the login path of password, OTP, RADIUS and
IdP logins (anonymous PKINIT armor, critic P1-10): it stays an RSA
certificate from ``KDCs_PKINIT_Certs``. The first server gets it from
``CertDB.pki_issue_certificate()`` (local CA, no certmonger helper
switching); replicas and the self-signed FAST certificate use certmonger.
"""

import inspect
from unittest import mock

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ipaplatform.paths import paths
from ipapython.dogtag import KDC_PROFILE
from ipaserver.install import krbinstance


@pytest.mark.parametrize('configured, expected', [
    (('rsa', '2048'), ('rsa', '2048')),
    (('rsa', '4096'), ('rsa', '4096')),
    (('RSA', '3072'), ('RSA', '3072')),
    (('mldsa', '65'), ('rsa', '2048')),
    (('mldsa', '87'), ('rsa', '2048')),
    (('ec', '256'), ('rsa', '2048')),
    ((None, None), ('rsa', '2048')),
])
def test_pkinit_key_type(configured, expected):
    assert krbinstance.pkinit_key_type(*configured) == expected


def make_krb():
    krb = krbinstance.KrbInstance(fstore=mock.Mock())
    krb.fqdn = 'ng1.ipa.test'
    krb.realm = 'IPA.TEST'
    krb.suffix = 'dc=ipa,dc=test'
    krb.subject_base = 'O=IPA.TEST'
    krb.config_pkinit = True
    return krb


@pytest.mark.parametrize('certmonger_ca', ['IPA', 'SelfSign'])
def test_certmonger_request_forces_rsa(monkeypatch, certmonger_ca):
    request = mock.Mock()
    modify_helper = mock.Mock()
    monkeypatch.setattr(krbinstance.certmonger, 'request_and_wait_for_cert',
                        request)
    monkeypatch.setattr(krbinstance.certmonger, 'modify_ca_helper',
                        modify_helper)
    monkeypatch.setattr(krbinstance.installutils, 'lookup_key_type',
                        lambda api: ('mldsa', '65'))
    krb = make_krb()
    # the first-server shape that used to switch the certmonger helper to
    # dogtag-submit: no master, no PKCS#12, PKINIT requested
    krb.master_fqdn = None
    krb.pkcs12_info = None
    krb._call_certmonger(certmonger_ca=certmonger_ca)
    request.assert_called_once()
    kwargs = request.call_args.kwargs
    assert kwargs['ca'] == certmonger_ca
    assert kwargs['profile'] == KDC_PROFILE
    assert kwargs['keytype'] == 'rsa'
    assert kwargs['keysize'] == '2048'
    assert kwargs['certpath'] == (paths.KDC_CERT, paths.KDC_KEY)
    assert kwargs['principal'] == 'krbtgt/IPA.TEST@IPA.TEST'
    assert kwargs['post_command'] == 'renew_kdc_cert'
    modify_helper.assert_not_called()


def test_no_dogtag_submit_helper():
    source = inspect.getsource(krbinstance)
    assert 'CERTMONGER_DOGTAG_SUBMIT' not in source
    assert '--agent-submit' not in source
    assert 'modify_ca_helper' not in source


def fake_certificate(private_key):
    cert = mock.Mock()
    cert.public_key.return_value = private_key.public_key()
    return cert


@pytest.fixture
def issuance(monkeypatch):
    certdb = mock.Mock()
    start_tracking = mock.Mock()
    monkeypatch.setattr(krbinstance.certs, 'CertDB',
                        mock.Mock(return_value=certdb))
    monkeypatch.setattr(krbinstance.certmonger, 'start_tracking',
                        start_tracking)
    monkeypatch.setattr(krbinstance.os, 'chmod', mock.Mock())
    monkeypatch.setattr(krbinstance, 'api', mock.Mock())
    return certdb, start_tracking


def test_first_server_issues_through_pki_issue_certificate(monkeypatch,
                                                            issuance):
    certdb, start_tracking = issuance
    cert = fake_certificate(rsa.generate_private_key(65537, 2048))
    monkeypatch.setattr(krbinstance.x509, 'load_certificate_from_file',
                        mock.Mock(return_value=cert))
    krb = make_krb()
    krb._get_certificate()
    certdb.create_from_cacert.assert_called_once_with()
    args, kwargs = certdb.pki_issue_certificate.call_args
    assert args == ('krbtgt', KDC_PROFILE, paths.KDC_KEY, paths.KDC_CERT)
    assert kwargs['othername_2_san'].startswith(
        'otherName.2 = 1.3.6.1.5.2.2;')
    tracking = start_tracking.call_args.kwargs
    assert tracking['profile'] == KDC_PROFILE
    assert tracking['post_command'] == 'renew_kdc_cert'
    assert tracking['storage'] == 'FILE'
    assert krb.cert is cert


def test_first_server_refuses_a_non_rsa_kdc_certificate(monkeypatch,
                                                         issuance):
    """A non-RSA KDC certificate would break PKINIT (and every login that
    uses anonymous PKINIT armor): the caller falls back to the
    self-signed certificate."""
    _certdb, start_tracking = issuance
    cert = fake_certificate(ec.generate_private_key(ec.SECP256R1()))
    monkeypatch.setattr(krbinstance.x509, 'load_certificate_from_file',
                        mock.Mock(return_value=cert))
    krb = make_krb()
    with pytest.raises(RuntimeError, match='RSA'):
        krb._get_certificate()
    start_tracking.assert_not_called()

    krb.promote = False
    selfsigned = mock.Mock()
    for name, value in (('stop_tracking_certs', mock.Mock()),
                        ('issue_selfsigned_pkinit_certs', selfsigned),
                        ('print_msg', mock.Mock()),
                        ('pkinit_enable', mock.Mock())):
        monkeypatch.setattr(krb, name, value)
    krb.issue_ipa_ca_signed_pkinit_certs()
    selfsigned.assert_called_once_with()
    krb.pkinit_enable.assert_not_called()


@pytest.mark.parametrize('promote, method', [
    (False, '_get_certificate'), (True, '_call_certmonger')])
def test_issuance_path(monkeypatch, promote, method):
    krb = make_krb()
    krb.promote = promote
    calls = []
    for name in ('_get_certificate', '_call_certmonger'):
        monkeypatch.setattr(krb, name,
                            lambda *a, _n=name, **k: calls.append(_n))
    for name in ('_install_pkinit_ca_bundle', 'pkinit_enable'):
        monkeypatch.setattr(krb, name, mock.Mock())
    krb.issue_ipa_ca_signed_pkinit_certs()
    assert calls == [method]
    krb.pkinit_enable.assert_called_once_with()
