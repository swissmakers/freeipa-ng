#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.errors`."""

import json

import pytest

from ipaserver.ca import errors


def test_pki_exception_body():
    exc = errors.CertNotFoundException(
        'Certificate ID 0x3039 not found', attributes=[('certId', '12345')])
    body = exc.to_dict()
    assert body == {
        'Attributes': {'Attribute': [{'name': 'certId',
                                      'value': '12345'}]},
        'ClassName': 'com.netscape.certsrv.cert.CertNotFoundException',
        'Code': 404,
        'Message': 'Certificate ID 0x3039 not found',
    }
    assert json.loads(exc.to_json()) == body
    assert json.loads(exc.to_json(pretty=True)) == body


def test_hierarchy_and_codes():
    assert issubclass(errors.CertNotFoundException,
                      errors.ResourceNotFoundException)
    assert issubclass(errors.PKIException, errors.CAError)
    assert errors.BadRequestException().code == 400
    assert errors.ConflictingOperationException().code == 409
    assert errors.ServiceUnavailableException().code == 503
    assert errors.PKIException().code == 500


@pytest.mark.parametrize('cls', [errors.UnauthorizedException,
                                 errors.RequestNotAcceptable,
                                 errors.UnsupportedMediaType,
                                 errors.ServiceUnavailableException])
def test_unmapped_classes_sent_as_pkiexception(cls):
    exc = cls('x')
    assert exc.class_name not in errors.MAPPED_CLASS_NAMES
    assert exc.wire_class_name == errors.PKIException.class_name
    body = exc.to_dict()
    assert body['ClassName'] == 'com.netscape.certsrv.base.PKIException'
    assert body['Code'] == cls.code


def test_mapped_classes_kept():
    for name in errors.MAPPED_CLASS_NAMES:
        cls = errors.EXCEPTION_CLASSES[name]
        assert cls().wire_class_name == name


def test_parse_oracle_body():
    body = (b'{\n  "Attributes" : {\n    "Attribute" : [ {\n'
            b'      "name" : "certId",\n      "value" : "12345"\n'
            b'    } ]\n  },\n  "ClassName" : '
            b'"com.netscape.certsrv.cert.CertNotFoundException",\n'
            b'  "Code" : 404,\n  "Message" : '
            b'"Certificate ID 0x3039 not found"\n}')
    exc = errors.pki_exception_from_body(404, body)
    assert type(exc) is errors.CertNotFoundException
    assert exc.code == 404
    assert exc.message == 'Certificate ID 0x3039 not found'
    assert exc.attributes == [('certId', '12345')]


def test_parse_unknown_class_never_none():
    exc = errors.pki_exception_from_body(
        409, {'ClassName': 'com.netscape.ca.CANotLeafException',
              'Message': 'has children'})
    assert type(exc) is errors.PKIException
    assert exc.class_name == 'com.netscape.ca.CANotLeafException'
    assert exc.code == 409
    assert exc.wire_class_name == errors.PKIException.class_name


@pytest.mark.parametrize('body', [b'', b'<html>Not Found</html>', b'[1]',
                                  b'{"ClassName": 5}', None])
def test_parse_garbage(body):
    exc = errors.pki_exception_from_body(404, body)
    assert isinstance(exc, errors.PKIException)
    assert exc.code == 404


def test_parse_bad_code_falls_back_to_status():
    exc = errors.pki_exception_from_body(
        400, {'ClassName': errors.BadRequestException.class_name,
              'Code': 'x', 'Message': 'm'})
    assert exc.code == 400


def test_invalid_code_rejected():
    with pytest.raises(errors.CAValueError):
        errors.PKIException('x', code=99)
    with pytest.raises(errors.CAValueError):
        errors.PKIException('x', code=True)


def test_message_clipped():
    exc = errors.PKIException('x' * 5000)
    assert len(exc.message) == 1024


def test_to_pki_exception():
    exc = errors.CertNotFoundException('a')
    assert errors.to_pki_exception(exc) is exc
    mapped = errors.to_pki_exception(errors.StorageUnavailable('ldap'))
    assert isinstance(mapped, errors.ServiceUnavailableException)
    assert 'ldap' not in mapped.message
    assert isinstance(errors.to_pki_exception(errors.CodecError('bad')),
                      errors.BadRequestException)
    assert isinstance(
        errors.to_pki_exception(errors.PolicyRejected('no')),
        errors.BadRequestException)
    generic = errors.to_pki_exception(RuntimeError('secret detail'))
    assert type(generic) is errors.PKIException
    assert 'secret' not in generic.message
    assert type(errors.to_pki_exception(errors.TokenError('pin'))) is \
        errors.PKIException


def test_pkcs11_error():
    exc = errors.PKCS11Error(0xA0, 'C_Login', 'CKR_PIN_INCORRECT')
    assert str(exc) == 'C_Login failed: CKR_PIN_INCORRECT'
    assert errors.PKCS11Error(0x5, 'C_Sign').rv_name == '0x00000005'


def test_unsupported_profile_class():
    exc = errors.UnsupportedProfileClass('p1', 'externalProcessConstraintImpl',
                                         'never executed')
    assert 'externalProcessConstraintImpl' in str(exc)
    assert isinstance(exc, errors.ProfileError)


def test_acme_problem():
    sub = errors.RejectedIdentifier(
        'no', identifier={'type': 'dns', 'value': 'x.example'})
    exc = errors.CompoundProblem('several', subproblems=[sub])
    doc = exc.to_dict()
    assert doc['type'] == 'urn:ietf:params:acme:error:compound'
    assert doc['status'] == 403
    assert doc['subproblems'][0]['identifier']['value'] == 'x.example'
    again = errors.ACMEProblem.from_dict(json.loads(exc.to_json()))
    assert type(again) is errors.CompoundProblem
    assert type(again.subproblems[0]) is errors.RejectedIdentifier
    assert errors.BadNonce().status == 400
    assert errors.RateLimited().status == 429
    unknown = errors.ACMEProblem.from_dict({'type': 'urn:x', 'status': 1})
    assert type(unknown) is errors.ACMEProblem
    assert unknown.status == 500
    with pytest.raises(errors.CAValueError):
        errors.Malformed('x', subproblems=['bad'])
    assert 'algorithms' not in exc.to_dict()


def test_acme_problem_algorithms():
    # RFC 8555 6.2: badSignatureAlgorithm lists the accepted algorithms
    exc = errors.BadSignatureAlgorithm('no HS256',
                                       algorithms=('RS256', 'ES256'))
    doc = json.loads(exc.to_json())
    assert doc['algorithms'] == ['RS256', 'ES256']
    again = errors.ACMEProblem.from_dict(doc)
    assert type(again) is errors.BadSignatureAlgorithm
    assert again.algorithms == ['RS256', 'ES256']
    garbage = errors.ACMEProblem.from_dict(dict(doc, algorithms=[1]))
    assert garbage.algorithms is None
    for bad in ('RS256', [''], [None]):
        with pytest.raises(errors.CAValueError):
            errors.BadSignatureAlgorithm('x', algorithms=bad)


def test_all_acme_types_registered():
    expected = {
        'accountDoesNotExist', 'alreadyRevoked', 'badCSR', 'badNonce',
        'badPublicKey', 'badRevocationReason', 'badSignatureAlgorithm',
        'caa', 'compound', 'connection', 'dns', 'externalAccountRequired',
        'incorrectResponse', 'invalidContact', 'malformed',
        'orderNotReady', 'rateLimited', 'rejectedIdentifier',
        'serverInternal', 'tls', 'unauthorized', 'unsupportedContact',
        'unsupportedIdentifier', 'userActionRequired',
    }
    assert set(errors.ACME_PROBLEM_CLASSES) == expected


def _golden_error_bodies(golden):
    import glob
    import os
    base = golden.path('rest')
    for path in sorted(glob.glob(os.path.join(base, '*', '*.json'))):
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        response = data.get('response') if isinstance(data, dict) else None
        if not isinstance(response, dict):
            continue
        body = response.get('body')
        if isinstance(body, dict) and 'ClassName' in body:
            yield os.path.relpath(path, base), response['status'], body


def test_golden_error_bodies_parse(golden):
    """Every Dogtag 11.9 error body of the oracle capture round-trips."""
    seen = 0
    for name, status, body in _golden_error_bodies(golden):
        exc = errors.pki_exception_from_body(status, json.dumps(body))
        assert exc.code == body['Code'] == status, name
        assert exc.message == body['Message'], name
        assert exc.class_name == body['ClassName'], name
        cls = errors.EXCEPTION_CLASSES.get(body['ClassName'])
        assert cls is not None, (name, body['ClassName'])
        assert type(exc) is cls
        # ng re-serialises with the same shape (wire class may differ)
        again = exc.to_dict()
        assert again['Message'] == body['Message']
        assert again['Attributes'] == body['Attributes']
        seen += 1
    assert seen > 0
