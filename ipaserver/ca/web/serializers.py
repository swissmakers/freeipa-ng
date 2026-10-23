#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Dogtag JSON shapes (v2 and v1) and request body parsers.

``doc/ng/ca-design.md`` 9.4-9.5. Pure functions. *api* is ``'v2'`` or
``'rest'`` (v1); URLs generated for v1 use the ``/v1/`` segment like
Dogtag 11.9. Owner: W3-web.
"""

import logging

logger = logging.getLogger(__name__)

API_V2 = 'v2'
API_V1 = 'rest'
CERT_DATA_CA = 'ca'
CERT_DATA_TRANSPORT = 'transport'


def info():
    """``/pki/v2/info`` body."""
    raise NotImplementedError


def account(token):
    """Account body of ``account/login``."""
    raise NotImplementedError


def pem_certificate(der):
    """CertData ``Encoded`` framing (section 9.4.3)."""
    raise NotImplementedError


def java_date_string(value, tz):
    """Java ``Date.toString()`` of an aware datetime in *tz*.

    ``EEE MMM dd HH:mm:ss zzz yyyy`` with English names, e.g.
    ``Fri Oct 23 00:48:53 UTC 2026`` (design 4.4).
    """
    raise NotImplementedError


def cert_data(record, chain, tz, api, flavour=CERT_DATA_CA):
    """CertData dict (design 9.4.3).

    :param chain: DER certificates following the leaf (real issuer chain,
        D-CA-24)
    :param api: ``'v2'`` (``yyyy-MM-dd HH:mm:ss Z`` dates) or ``'rest'``
        (Java ``Date.toString()`` dates)
    :param flavour: ``'ca'`` or ``'transport'`` (KRA transport
        certificate: ``Date.toString()`` dates in both APIs, no
        ``Status``, ``PKCS7CertChain`` without trailing CRLF)
    """
    raise NotImplementedError


def cert_data_info(record, api):
    """CertDataInfo dict."""
    raise NotImplementedError


def cert_data_infos(records, api):
    """CertDataInfos dict."""
    raise NotImplementedError


def cert_request_info(request, base_url, api):
    """CertRequestInfo dict."""
    raise NotImplementedError


def cert_request_infos(results, base_url, api):
    """CertRequestInfos dict."""
    raise NotImplementedError


def enrollment_template(template):
    """CertEnrollmentRequest dict."""
    raise NotImplementedError


def cert_review(review, tz, api):
    """CertReviewResponse dict (exact shape of design 9.4.5).

    ``ProfilePolicySet`` is always present (``[{"policies": [...]}]``);
    review ``Input`` entries carry the Java class short name in
    ``ClassID`` and only ``name``/``Value`` attributes.
    """
    raise NotImplementedError


def authority_data(authority):
    """AuthorityData dict."""
    raise NotImplementedError


def profile_data_info(record, base_url):
    """ProfileDataInfo dict."""
    raise NotImplementedError


def profile_data_infos(records, total, base_url):
    """ProfileDataInfos dict."""
    raise NotImplementedError


def key_info(record, base_url, api):
    """KeyInfo dict (``keyURL`` with ``/kra/v2/`` or ``/kra/v1/``)."""
    raise NotImplementedError


def key_info_collection(records, total, base_url, api):
    """KeyInfoCollection dict."""
    raise NotImplementedError


def key_data(result):
    """KeyData dict."""
    raise NotImplementedError


def key_request_response(result, base_url, api):
    """KeyRequestResponse dict (URL forms of design 9.4.9)."""
    raise NotImplementedError


def domain_info(domain):
    """Security domain DomainInfo dict."""
    raise NotImplementedError


def parse_enrollment_request(obj):
    """Return ``(profile_id, inputs, renewal, serial_number)``.

    Reads only ``ProfileID``, ``Renewal``, ``SerialNumber`` and the
    ``name``/``Value`` pairs of ``Input[].Attribute[]``; every other
    member (``ClassID``, descriptors, approval or authentication data,
    flags) is ignored (design 10.3).

    :raises BadRequestException:
    """
    raise NotImplementedError


def parse_revocation_request(obj):
    """Return ``(reason_code, invalidity_date, comments)``.

    :raises BadRequestException:
    """
    raise NotImplementedError


def parse_resource_message(obj, expected_class):
    """Return the attributes of a Dogtag ResourceMessage as a dict.

    :raises BadRequestException: wrong ``ClassName`` or shape
    """
    raise NotImplementedError
