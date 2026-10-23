#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of the shared test helpers in ``conftest.py``."""

from cryptography import x509
from cryptography.hazmat.primitives import serialization


def test_wsgi_environ_exports_client_cert_like_mod_ssl(wsgi_environ,
                                                       ca_keypair):
    environ = wsgi_environ('POST', '/ca/v2/certrequests', body=b'{}',
                           content_type='application/json',
                           client_cert_der=ca_keypair.der)
    pem = environ['SSL_CLIENT_CERT'].encode('ascii')
    cert = x509.load_pem_x509_certificate(pem)
    assert cert.public_bytes(serialization.Encoding.DER) == ca_keypair.der
    assert environ['SSL_CLIENT_VERIFY'] == 'SUCCESS'
    assert environ['wsgi.url_scheme'] == 'https'
    assert environ['CONTENT_LENGTH'] == '2'
    # what mod_wsgi does not provide to applications (design 9.9)
    assert 'mod_ssl.var_lookup' not in environ
    assert 'HTTPS' not in environ


def test_wsgi_environ_headers_never_look_like_ssl_vars(wsgi_environ):
    environ = wsgi_environ(headers={'SSL-Client-Verify': 'SUCCESS',
                                    'X-Forwarded-For': '1.2.3.4'})
    assert environ['SSL_CLIENT_VERIFY'] == 'NONE'
    assert environ['HTTP_SSL_CLIENT_VERIFY'] == 'SUCCESS'
    assert 'SSL_CLIENT_CERT' not in environ


def test_wsgi_environ_raw_request_uri(wsgi_environ):
    environ = wsgi_environ(path='/ca/ocsp/MHcw/qe6v',
                           request_uri='/ca/ocsp/MHcw//qe6v')
    assert environ['PATH_INFO'] == '/ca/ocsp/MHcw/qe6v'
    assert environ['REQUEST_URI'] == '/ca/ocsp/MHcw//qe6v'
    plain = wsgi_environ(scheme='http')
    assert plain['SERVER_PORT'] == '80'
    assert 'SSL_CLIENT_VERIFY' not in plain
