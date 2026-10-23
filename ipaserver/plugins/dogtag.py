# Authors:
#   Ade Lee <alee@redhat.com>
#   Andrew Wnuk <awnuk@redhat.com>
#   Jason Gerard DeRose <jderose@redhat.com>
#   Rob Crittenden <rcritten@@redhat.com>
#   John Dennis <jdennis@redhat.com>
#   Fraser Tweedale <ftweedal@redhat.com>
#   Abhijeet Kasurde <akasurde@redhat.com>
#
# Copyright (C) 2014-2016  Red Hat, Inc.
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
# see file 'COPYING' for use and warranty information
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

r'''

==============================================
Backend plugin for RA using Dogtag (e.g. CMS)
==============================================

The backends ``ra``, ``ra_certprofile``, ``ra_lightweight_ca``, ``kra`` and
``ra_securitydomain`` talk to the certificate authority of the topology
through :mod:`ipaserver.ca.client`, a ``requests`` based client of the
Dogtag REST API (v2, falling back to v1 like ``support_v2``) that works
against Dogtag 11.9 servers and freeipa-ng CAs alike. The ``python3-pki``
library is not used.

Method names, signatures and return dictionaries are those of FreeIPA
4.13.4; so is the mapping of CA errors to ``ipalib.errors``
(``ipaserver.ca.client.ipa_error``). Fixes over 4.13.4:

* ``ra.find()`` maps the ``issuer`` option to the issuer DN filter
  (``issuerDN``); 4.13.4 sent ``issuedBy``, which Dogtag compares with the
  approving agent, so ``cert-find --ca/--issuer`` found nothing.
* ``ra.find()`` converts dates as UTC (4.13.4 used local time).
* ``ra_certprofile.list_profiles()`` pages through every profile (4.13.4
  saw only the first 20).
* ``ra.check_request_status()`` accepts the hex request ids of the v2 API.

Serial numbers and request ids are integers of arbitrary size; they are
sent to the CA in decimal and returned by the CA as ``0x`` hex strings.

Both ``ra_plugin = dogtag`` (written by 4.x installers) and
``ra_plugin = ipaca`` select these backends.
'''

import calendar
import contextlib
import logging
import os
import time

from ipalib import Backend, api, x509
from ipalib.constants import RA_PLUGINS
from ipapython.dn import DN
from ipapython import dogtag
from ipaserver.masters import find_providing_server

from ipaserver.ca import client as ca_client
from ipaserver.ca import constants as ca_constants
from ipaserver.ca import errors as ca_errors

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------

from ipalib import Registry, errors, SkipPluginModule  # noqa: E402

# We only load the dogtag RA plugin if it is necessary to do so.
# This is legacy code from when multiple RA backends were supported.
#
# If the plugins are loaded by the server then load the RA backend.
#
if api.isdone("finalize") and not (
    api.env.ra_plugin in RA_PLUGINS or api.env.context == 'installer'
):
    # In this case, abort loading this plugin module...
    raise SkipPluginModule(reason='Not loading dogtag RA plugin')

from ipaserver.plugins import rabase  # noqa: E402
from ipalib.constants import TYPE_ERROR  # noqa: E402
from ipalib import _  # noqa: E402
from ipaplatform.paths import paths  # noqa: E402

register = Registry()

#: revocation reason labels indexed by RFC 5280 code (7 is unused)
REVOCATION_REASONS = (
    "Unspecified",
    "Key_Compromise",
    "CA_Compromise",
    "Affiliation_Changed",
    "Superseded",
    "Cessation_of_Operation",
    "Certificate_Hold",
    "NOTUSED",  # value 7 is not used
    "Remove_from_CRL",
    "Privilege_Withdrawn",
    "AA_Compromise",
)


def support_v2(client):
    """Select the REST API of *client* like the 4.13.4 helper.

    PKI API failover is completely determined by the remote server version.
    In IPA it is possible that an 11.7.0 CA has been deployed but not
    upgraded so it doesn't expose the v2 API. ``GET /pki/v2/info`` decides:
    any failure falls back to v1 (``/ca/rest``).

    :param client: :class:`ipaserver.ca.client.DogtagClient`
    :returns: *client*
    """
    client.detect_api()
    return client


def _pem_body(encoded):
    """Return the base64 body of a CertData ``Encoded`` PEM string."""
    if not isinstance(encoded, str):
        raise ca_client.ResponseError("certificate data without PEM")
    match = x509.PEM_CERT_REGEX.search(encoded.encode('utf-8'))
    if match:
        encoded = match.group(2).decode('utf-8')
    return encoded


def _hex_id(value, what):
    """Parse a ``0x`` hex id from CA JSON."""
    if not isinstance(value, str) or not value.lower().startswith('0x'):
        raise ca_client.ResponseError("invalid %s in CA response: %r"
                                      % (what, value))
    try:
        return int(value[2:], 16)
    except ValueError:
        raise ca_client.ResponseError("invalid %s in CA response: %r"
                                      % (what, value)) from None


class APIClient(Backend):
    """Simple Dogtag API client to be subclassed by other backends.

    This class is a context manager.  Authenticated calls must be
    executed in a ``with`` suite::

        @register()
        class ra_certprofile(APIClient):
            path = 'profile'
            ...

        with api.Backend.ra_certprofile as profile_api:
            # REST client is now logged in
            profile_api.create_profile(...)

    Inside the suite ``self.client`` is the logged in
    :class:`ipaserver.ca.client.DogtagClient`.
    """
    DEFAULT_PROFILE = dogtag.DEFAULT_PROFILE
    KDC_PROFILE = dogtag.KDC_PROFILE
    OCSP_PROFILE = dogtag.OCSP_PROFILE
    SUBSYSTEM_PROFILE = dogtag.SUBSYSTEM_PROFILE
    AUDIT_PROFILE = dogtag.AUDIT_PROFILE
    CACERT_PROFILE = dogtag.CACERT_PROFILE
    CASERVER_PROFILE = dogtag.CASERVER_PROFILE
    KRA_AUDIT_PROFILE = dogtag.KRA_AUDIT_PROFILE
    KRA_STORAGE_PROFILE = dogtag.KRA_STORAGE_PROFILE
    KRA_TRANSPORT_PROFILE = dogtag.KRA_TRANSPORT_PROFILE

    def raise_certificate_operation_exception(self, func_name, exc):
        """
        :param func_name: function name where error occurred

        :param exc:       the exception being raised

        Raise an appropriate exception and log the error message.

        This differs from the ra class raise_certificate_operation_error
        in that it takes a raw exception instead of an error message and
        attempts to return the correct exception type, which may not
        be a CertificateOperationError
        """
        if exc is None:
            err_msg = _('Unable to communicate with CMS')
            error = errors.CertificateOperationError(error=err_msg)
        else:
            error = ca_client.ipa_error(exc, func_name)
            err_msg = getattr(exc, 'message', None) or str(exc)
        logger.error('%s.%s(): %s', type(self).__name__, func_name, err_msg)
        raise error

    def __init__(self, api):
        self.client = None
        self._ca_host = None
        self.override_port = None
        if api.env.in_tree:
            self.client_certfile = os.path.join(
                api.env.dot_ipa, 'ra-agent.pem')

            self.client_keyfile = os.path.join(
                api.env.dot_ipa, 'ra-agent.key')
        else:
            self.client_certfile = paths.RA_AGENT_PEM
            self.client_keyfile = paths.RA_AGENT_KEY
        super(APIClient, self).__init__(api)
        self.ca_cert = api.env.tls_ca_cert

    @property
    def ca_host(self):
        if self._ca_host is not None:
            return self._ca_host

        preferred = [api.env.ca_host]
        if api.env.host != api.env.ca_host:
            preferred.append(api.env.host)
        ca_host = find_providing_server(
            'CA', conn=self.api.Backend.ldap2, preferred_hosts=preferred,
            api=self.api
        )
        if ca_host is None:
            # needed during installation, CA is not yet set as enabled
            ca_host = api.env.ca_host
        object.__setattr__(self, '_ca_host', ca_host)
        return ca_host

    def new_client(self, host=None, port=None, client_cert=None,
                   client_key=None):
        """Return a :class:`DogtagClient` for the CA host (not logged in).

        Uses ``override_port`` (or 443), ``api.env.tls_ca_cert`` and the RA
        agent certificate (``client_cert=False``: no client certificate).
        """
        if client_cert is None:
            client_cert = paths.RA_AGENT_PEM
            client_key = client_key or paths.RA_AGENT_KEY
        return ca_client.DogtagClient(
            host or self.ca_host,
            port=port or self.override_port or 443,
            ca_bundle=self.ca_cert,
            client_cert=client_cert,
            client_key=client_key)

    def __enter__(self):
        # Refresh the ca_host property
        object.__setattr__(self, '_ca_host', None)
        client = support_v2(self.new_client())
        object.__setattr__(self, 'client', client)
        try:
            account = client.login('ca')
        except ca_errors.CAError as e:
            logger.debug("PKI API login failed %s", e)
            client.close()
            object.__setattr__(self, 'client', None)
            raise ca_client.ipa_error(e, 'login') from None
        logger.debug('PKI API login as %s', account.get('id'))
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        client = self.client
        if client is None:
            return
        try:
            # this shouldn't fail but it also shouldn't fail the call
            client.logout('ca')
        finally:
            client.close()
            object.__setattr__(self, 'client', None)


@register()
class ra(rabase.rabase, APIClient):
    """
    Request Authority backend plugin.
    """
    DEFAULT_PROFILE = dogtag.DEFAULT_PROFILE

    def __init__(self, api):
        super(ra, self).__init__(api)
        self.client = None

    def get_client(self):
        """Create ``self.client`` (one client per ``ra`` method call)."""
        old = self.client
        if old is not None:
            old.close()
        client = support_v2(self.new_client())
        object.__setattr__(self, 'client', client)
        return client

    @contextlib.contextmanager
    def _client(self):
        client = self.get_client()
        try:
            yield client
        finally:
            client.close()
            object.__setattr__(self, 'client', None)

    def raise_certificate_operation_error(
        self, func_name, err_msg=None, detail=None
    ):
        """
        :param func_name: function name where error occurred

        :param err_msg:   diagnostic error message, if not supplied it will be
                          'Unable to communicate with CMS'
        :param detail:    extra information that will be appended to err_msg
                          inside a parenthesis. This may be an HTTP status msg

        Raise a CertificateOperationError and log the error message.
        """
        if err_msg is None:
            err_msg = _('Unable to communicate with CMS')

        if detail is not None:
            err_msg = u'%s (%s)' % (err_msg, detail)

        logger.error('%s.%s(): %s', type(self).__name__, func_name, err_msg)
        if detail == 404:
            raise errors.NotFound(reason=err_msg)
        raise errors.CertificateOperationError(error=err_msg)

    def _raise(self, func_name, exc):
        """Raise the 4.13.4 ipalib error for a client exception."""
        error = ca_client.ipa_error(exc, func_name)
        logger.error('%s.%s(): %s', type(self).__name__, func_name, error)
        raise error from None

    def check_request_status(self, request_id):
        """
        :param request_id: request ID

        Check status of a certificate signing request.

        The function returns a simple dictionary consisting of:
        +-------------------+---------------+---------------+
        |result name        |result type    |comments       |
        +===================+===============+===============+
        |serial_number      |int [1]_       |               |
        +-------------------+---------------+---------------+
        |request_id         |int [1]_       |               |
        +-------------------+---------------+---------------+
        |cert_request_status|unicode [2]_   |               |
        +-------------------+---------------+---------------+
        |request_type       |unicode [3]_   |               |
        +-------------------+---------------+---------------+

        .. [1] The certID and requestId values are returned as
               string hex regardless of what the request contains.
               They are converted to integers in the return value.

        .. [2] request_status may be one of:

               - "begin"
               - "pending"
               - "approved"
               - "svc_pending"
               - "canceled"
               - "rejected"
               - "complete"

        .. [3] request_type is not necessarily an enrollment request.
               If can, for example, be a revocation request. We don't
               limit that here. It is the caller's responsibility.
        """
        logger.debug('%s.check_request_status()', type(self).__name__)

        # Convert serial number to integral type from string to properly handle
        # radix issues. Note: the int object constructor will properly handle
        # large magnitude integral values by returning a Python long type when
        # necessary.
        request_id = int(request_id, 0)

        with self._client() as client:
            try:
                request = client.get_request(request_id)
            except ca_errors.RequestNotFoundException:
                raise errors.NotFound(
                    reason="Request ID %s not found" % hex(request_id))
            except ca_client.HTTPStatusError as e:
                if e.code == 404:
                    raise errors.NotFound(
                        reason="Request ID %s not found" % hex(request_id))
                self.raise_certificate_operation_error(
                    'check_request_status',
                    err_msg=e.message,
                    detail=e.code
                )
            except ca_errors.CAError as e:
                self._raise('check_request_status', e)

        if request.get('operationResult') != "success":
            self.raise_certificate_operation_error(
                'check_request_status',
                request.get('operationResult'),
                request.get('errorMessage'))

        # reformat the response to what IPA expects
        cmd_result = {}
        try:
            if request.get('certId'):  # the cert may not have been issued
                cmd_result['serial_number'] = _hex_id(
                    request['certId'], 'certId')
            rid = ca_client.request_id_from_info(request)
            # v2 returns the hex requestID, v1 the decimal URL segment
            cmd_result['request_id'] = ca_client.parse_id(rid, 'request id')
        except ca_errors.CAError as e:
            self._raise('check_request_status', e)
        cmd_result['cert_request_status'] = request.get('requestStatus')
        cmd_result['request_type'] = request.get('requestType')

        return cmd_result

    def get_certificate(self, serial_number):
        """
        Retrieve an existing certificate.

        :param serial_number: Certificate serial number.  May be int,
                              decimal string, or hex string with "0x"
                              prefix.

        The function returns a simple dictionary consisting of:
        +-----------------+---------------+---------------+
        |result name      |result type    |comments       |
        +=================+===============+===============+
        |certificate      |unicode [1]_   |               |
        +-----------------+---------------+---------------+
        |serial_number    |int            |               |
        +-----------------+---------------+---------------+
        |serial_number_hex|unicode [2]_   |               |
        +-----------------+---------------+---------------+
        |revocation_reason|int [3]_       |               |
        +-----------------+---------------+---------------+

        .. [1] base64 body of the PEM certificate

        .. [2] Always a string hex value (``0x`` + lowercase, as the CA
               reports it).

        .. [3] revocation reason may be one of:

               - 0 = UNSPECIFIED
               - 1 = KEY_COMPROMISE
               - 2 = CA_COMPROMISE
               - 3 = AFFILIATION_CHANGED
               - 4 = SUPERSEDED
               - 5 = CESSATION_OF_OPERATION
               - 6 = CERTIFICATE_HOLD
               - 8 = REMOVE_FROM_CRL
               - 9 = PRIVILEGE_WITHDRAWN
               - 10 = AA_COMPROMISE

        """
        logger.debug('%s.get_certificate()', type(self).__name__)
        if isinstance(serial_number, str):
            serial_number = int(serial_number, 0)

        with self._client() as client:
            try:
                cert = client.get_cert(serial_number)
                # The 'cert' plugin expects the result to be base64-encoded
                # X.509 DER. The CA returns the cert as PEM; strip the PEM
                # headers with PEM_CERT_REGEX.
                certificate = _pem_body(cert.get('Encoded')).strip()
                serial_hex = cert.get('id')
                serial = _hex_id(serial_hex, 'id')
            except ca_errors.CertNotFoundException:
                raise errors.NotFound(
                    reason="Certificate ID %s not found" % hex(serial_number))
            except ca_errors.CAError as e:
                logger.debug("%s", e)
                self._raise('get_certificate', e)

        # Return command result
        cmd_result = {}
        cmd_result['certificate'] = certificate
        cmd_result['serial_number'] = serial
        cmd_result['serial_number_hex'] = serial_hex

        if 'RevocationReason' in cert:
            cmd_result['revocation_reason'] = cert['RevocationReason']

        return cmd_result

    def request_certificate(
            self, csr, profile_id, ca_id, request_type='pkcs10'):
        """
        :param csr: The certificate signing request.
        :param profile_id: The profile to use for the request.
        :param ca_id: The Authority ID to send request to. ``None`` is allowed.
        :param request_type: The request type (defaults to ``'pkcs10'``).

        Submit certificate signing request. Pending requests (system
        profiles without an authenticator) are approved with the RA agent.

        For our purposes we only handle one CSR at a time so only
        examine the first request.

        The function returns a simple dictionary consisting of:
        +-------------------+---------------+---------------+
        |result name        |result type    |comments       |
        +===================+===============+===============+
        |certificate        |unicode [1]_   |               |
        +-------------------+---------------+---------------+
        |request_id         |unicode [2]_   |               |
        +-------------------+---------------+---------------+
        |cert_request_status|unicode        |               |
        +-------------------+---------------+---------------+

        .. [1] base64-encoded value of the certificate

        .. [2] The request_id (``0x`` hex with the v2 API, decimal with
               v1, as the CA reports it)

        """
        logger.debug('%s.request_certificate()', type(self).__name__)

        inputs = dict()
        inputs['cert_request_type'] = 'pkcs10'
        inputs['cert_request'] = csr

        with self._client() as client:
            try:
                result = client.enroll(profile_id, inputs, issuer_id=ca_id)
            except ca_errors.CAError as e:
                raise ca_client.ipa_error(e, 'request_certificate') from None

        if len(result) != 1:
            raise errors.CertificateOperationError(
                error="Expected one certificate and got %d" % len(result))
        result = result[0]

        request_data = result.request
        if request_data.get('requestStatus') != \
                ca_constants.REQUEST_STATE_COMPLETE or \
                result.certificate is None:
            raise errors.CertificateOperationError(
                error=request_data.get('errorMessage'))
        try:
            s = _pem_body(result.certificate.get('Encoded'))
        except ca_errors.CAError as e:
            raise ca_client.ipa_error(e, 'request_certificate') from None

        cmd_result = {}
        cmd_result['certificate'] = ''.join(s.splitlines())
        cmd_result['request_id'] = result.request_id
        cmd_result['cert_request_status'] = request_data.get('requestStatus')

        return cmd_result

    def get_pki_version(self):
        """
        Retrieve the version of a remote PKI server.

        Returns a version string like "11.6.0"
        """
        client = self.new_client(client_cert=False)
        try:
            info = client.get_info()
            version = info.get('Version')
            if not isinstance(version, str) or not version:
                raise ca_client.ResponseError("no version in PKI info")
        except ca_errors.CAError as e:
            self._raise('get_pki_version', e)
        finally:
            client.close()

        return version

    def revoke_certificate(self, serial_number, revocation_reason=0):
        """
        :param serial_number: Certificate serial number. Must be a string value
                              because serial numbers may be of any magnitude
                              The string value should be decimal, but may
                              optionally be prefixed with a hex radix prefix
                              if the integral value is represented as
                              hexadecimal. If no radix prefix is supplied
                              the string will be interpreted as decimal.
        :param revocation_reason: Integer code of revocation reason.

        Revoke a certificate.

        The function returns a simple dictionary consisting of:
        +---------------+---------------+---------------+
        |result name    |result type    |comments       |
        +---------------+---------------+---------------+
        |revoked        |bool           |               |
        +---------------+---------------+---------------+
        """
        logger.debug('%s.revoke_certificate()', type(self).__name__)
        if type(revocation_reason) is not int:
            raise TypeError(TYPE_ERROR % ('revocation_reason', int,
                                          revocation_reason,
                                          type(revocation_reason)))

        if revocation_reason == 7:
            self.raise_certificate_operation_error(
                'revoke_certificate',
                detail='7 is not a valid revocation reason'
            )
        if not 0 <= revocation_reason < len(REVOCATION_REASONS):
            self.raise_certificate_operation_error(
                'revoke_certificate',
                detail='%d is not a valid revocation reason'
                % revocation_reason
            )

        with self._client() as client:
            try:
                # The review returns the revocation nonce when the CA has
                # nonces enabled (IPA disables them); it shares the HTTP
                # session with the revocation like the pki library.
                review = client.review_cert(serial_number)
                result = client.revoke_cert(
                    serial_number,
                    REVOCATION_REASONS[revocation_reason],
                    nonce=review.get('Nonce'),
                )
            except ca_errors.CAError as e:
                self._raise('revoke_certificate', e)

        request_status = result.get('operationResult')
        if request_status != 'success':
            self.raise_certificate_operation_error(
                'revoke_certificate',
                request_status,
                result.get('errorMessage')
            )

        # Return command result
        cmd_result = {}

        # We can assume the revocation was successful because if it failed
        # then REST will return a non-200 or operationalResult will not
        # be 'success'.
        cmd_result['revoked'] = True

        return cmd_result

    def take_certificate_off_hold(self, serial_number):
        """
        :param serial_number: Certificate serial number. Must be a string value
                              because serial numbers may be of any magnitude.
                              The string value should be decimal, but
                              may optionally be prefixed with a hex radix
                              prefix if the integral value is represented as
                              hexadecimal. If no radix prefix is supplied
                              the string will be interpreted as decimal.

        Take revoked certificate off hold.

        The command returns a dict with these possible key/value pairs.
        Some key/value pairs may be absent.

        +---------------+---------------+---------------+
        |result name    |result type    |comments       |
        +===============+===============+===============+
        |unrevoked      |boolean        |               |
        +---------------+---------------+---------------+
        |error_string   |unicode        |               |
        +---------------+---------------+---------------+
        """

        logger.debug('%s.take_certificate_off_hold()', type(self).__name__)

        # Convert serial number to integral type from string to properly handle
        # radix issues. Note: the int object constructor will properly handle
        # large magnitude integral values by returning a Python long type when
        # necessary.
        serial_number = int(serial_number, 0)

        with self._client() as client:
            try:
                result = client.unrevoke_cert(serial_number)
            except ca_errors.CertNotFoundException:
                raise errors.NotFound(
                    reason="Certificate ID %s not found" % hex(serial_number))
            except ca_errors.CAError as e:
                self._raise('take_certificate_off_hold', e)

        request_status = result.get('operationResult')
        if request_status != 'success':
            self.raise_certificate_operation_error(
                'take_certificate_off_hold',
                result.get('errorMessage')
            )

        # Return command result
        cmd_result = {}

        if result.get('errorMessage'):
            cmd_result['error_string'] = result['errorMessage']

        # We can assume the un-revocation was successful because if it failed
        # then REST will return a non-200 or operationalResult will not
        # be 'success'.
        cmd_result['unrevoked'] = True

        return cmd_result

    def find(self, options):
        """
        Search for certificates

        :param options: dictionary of search options
        """

        def convert_time(value):
            """
            Convert a date (YYYY-MM-DD, UTC) to milliseconds for dogtag
            """
            ts = time.strptime(value, '%Y-%m-%d')
            return int(calendar.timegm(ts) * 1000)

        logger.debug('%s.find()', type(self).__name__)

        search_params = dict()

        # option_types is a tuple that consists of:
        #   1. attribute name passed from IPA API
        #   2. CertSearchRequest keyword of the pki library
        # ``issuer`` is the issuer DN (``issuerDN``); 4.13.4 sent it as
        # ``issued_by``, which Dogtag compares with the approving agent.

        option_types = (
            ('exactly', 'match_exactly'),
            ('subject', 'common_name'),
            ('issuer', 'issuer_dn'),
            ('revocation_reason', 'revocation_reason'),
            ('min_serial_number', 'serial_from'),
            ('max_serial_number', 'serial_to'),
            ('status', 'status'),
        )

        for (attr, dattr) in option_types:
            if attr in options:
                value = options[attr]
                if isinstance(value, DN):
                    value = str(value)
                search_params[dattr] = value

        # date_types is a tuple that consists of:
        #   1. attribute name passed from IPA API
        #   2. CertSearchRequest keyword of the pki library
        #   the date value is converted to a form that PKI wants

        date_types = (
            ('validnotbefore_from', 'valid_not_before_from'),
            ('validnotbefore_to', 'valid_not_before_to'),
            ('validnotafter_from', 'valid_not_after_from'),
            ('validnotafter_to', 'valid_not_after_to'),
            ('issuedon_from', 'issued_on_from'),
            ('issuedon_to', 'issued_on_to'),
            ('revokedon_from', 'revoked_on_from'),
            ('revokedon_to', 'revoked_on_to'),
        )

        for (attr, dattr) in date_types:
            if attr in options:
                epoch = convert_time(options[attr])
                search_params[dattr] = str(epoch)

        sizelimit = options.get('sizelimit', 0)
        if sizelimit == 0:
            sizelimit = 0x7fffffff

        with self._client() as client:
            try:
                criteria = ca_client.build_cert_search_request(
                    **search_params)
                logger.debug('%s.find(): request: %s', type(self).__name__,
                             criteria)
                certs = client.search_certs(criteria, size=sizelimit)
                results = []
                for cert in certs:
                    response_request = {}
                    response_request['serial_number'] = _hex_id(
                        cert.get('id'), 'id')
                    response_request["serial_number_hex"] = cert['id']
                    response_request['subject'] = cert.get('SubjectDN')
                    response_request['issuer'] = cert.get('IssuerDN')
                    response_request['valid_not_before'] = cert.get(
                        'NotValidBefore')
                    response_request['valid_not_after'] = cert.get(
                        'NotValidAfter')
                    response_request['status'] = cert.get('Status')
                    results.append(response_request)
            except ca_errors.CAError as e:
                self._raise('find', e)

        return results

    def updateCRL(self, wait='false'):
        """
        Force update of the CRL

        :param wait: if true, the call will be synchronous and return only
                     when the CRL has been generated
        """
        logger.debug('%s.updateCRL()', type(self).__name__)
        # Dogtag peer: a Dogtag server answers on 8443 only (the caller
        # sets override_port); the native CA serves the servlet on 443.
        client = ca_client.DogtagClient(
            self.ca_host, port=self.override_port or 443,
            ca_bundle=self.ca_cert,
            client_cert=self.client_certfile,
            client_key=self.client_keyfile)
        try:
            result = client.update_crl(wait=wait)
        except ca_errors.CAError as e:
            self._raise('updateCRL', e)
        finally:
            client.close()

        # Return command result
        cmd_result = {}

        if 'crlIssuingPoint' in result:
            cmd_result['crlIssuingPoint'] = result['crlIssuingPoint']
        if 'crlUpdate' in result:
            cmd_result['crlUpdate'] = result['crlUpdate']

        return cmd_result


# ----------------------------------------------------------------------------
@register()
class kra(Backend):
    """
    KRA backend plugin (for Vault)
    """

    def __init__(self, api, kra_port=443):
        self.kra_port = kra_port
        super(kra, self).__init__(api)

    @property
    def kra_host(self):
        """
        :return:   host
                   as str

        Select our KRA host.
        """
        preferred = [api.env.ca_host]
        if api.env.host != api.env.ca_host:
            preferred.append(api.env.host)

        kra_host = find_providing_server(
            'KRA', self.api.Backend.ldap2, preferred_hosts=preferred,
            api=self.api
        )
        if kra_host is None:
            # needed during installation, KRA is not yet set as enabled
            kra_host = api.env.ca_host
        return kra_host

    @contextlib.contextmanager
    def get_client(self):
        """
        Returns a KRA client (:class:`ipaserver.ca.client.DogtagClient`
        authenticated with the RA agent certificate) to access KRA services.

        Raises a generic exception if KRA is not enabled.
        """

        if not self.api.Command.kra_is_enabled()['result']:
            raise RuntimeError('KRA service is not enabled')

        client = ca_client.DogtagClient(
            self.kra_host, port=self.kra_port,
            ca_bundle=paths.IPA_CA_CRT,
            client_cert=paths.RA_AGENT_PEM,
            client_key=paths.RA_AGENT_KEY)
        try:
            yield support_v2(client)
        finally:
            client.close()


@register()
class ra_certprofile(APIClient):
    """
    Profile management backend plugin.
    """

    def create_profile(self, profile_data):
        """
        Import the profile into Dogtag
        """
        try:
            self.client.create_profile_raw(profile_data)
        except ca_errors.ConflictingOperationException as e:
            # profile exists
            raise errors.RemoteRetrieveError(reason=str(e))
        except ca_errors.CAError as e:
            self.raise_certificate_operation_exception(
                'create_profile', e)

    def read_profile(self, profile_id):
        """
        Read the profile configuration from Dogtag
        """
        try:
            profile = self.client.get_profile_raw(profile_id)
        except ca_errors.CAError as e:
            self.raise_certificate_operation_exception(
                'read_profile', e)
        # Profiles are Java properties (ISO-8859-1); ng CAs answer UTF-8.
        # Return UTF-8 bytes like 4.13.4 (response.text.encode('utf-8')).
        try:
            text = profile.decode('utf-8')
        except UnicodeDecodeError:
            text = profile.decode('iso-8859-1')
        return text.encode("utf-8")

    def update_profile(self, profile_id, profile_data):
        """
        Update the profile configuration in Dogtag
        """
        try:
            self.client.update_profile_raw(profile_id, profile_data)
        except ca_errors.CAError as e:
            self.raise_certificate_operation_exception(
                'update_profile', e)

    def enable_profile(self, profile_id):
        """
        Enable the profile in Dogtag
        """
        try:
            self.client.enable_profile(profile_id)
        except ca_errors.ConflictingOperationException as e:
            raise errors.RemoteRetrieveError(reason=str(e))
        except ca_errors.CAError as e:
            self.raise_certificate_operation_exception(
                'enable_profile', e)

    def disable_profile(self, profile_id):
        """
        Disable the profile in Dogtag
        """
        try:
            self.client.disable_profile(profile_id)
        except ca_errors.ConflictingOperationException as e:
            raise errors.RemoteRetrieveError(reason=str(e))
        except ca_errors.CAError as e:
            self.raise_certificate_operation_exception(
                'disable_profile', e)

    def delete_profile(self, profile_id):
        """
        Delete the profile from Dogtag
        """
        try:
            self.client.delete_profile(profile_id)
        except ca_errors.ProfileNotFoundException:
            raise errors.NotFound(
                reason="Profile ID %s not found" % profile_id)
        except ca_errors.CAError as e:
            self.raise_certificate_operation_exception(
                'delete_profile', e)

    def list_profiles(self):
        """Return every CA profile (all pages)."""
        try:
            profiles = self.client.list_profiles()
        except ca_errors.CAError as e:
            self.raise_certificate_operation_exception(
                'list_profiles', e)

        results = []
        for profile in profiles:
            response = {}
            response['profile_id'] = profile.get('profileId')
            response['profile_name'] = profile.get('profileName')
            response['profile_enabled'] = str(profile.get('profileEnable'))
            results.append(response)

        return results


@register()
class ra_lightweight_ca(APIClient):
    """
    Lightweight CA management backend plugin.
    """

    def _get_ca(self, ca_id, func_name):
        try:
            return self.client.get_authority(ca_id)
        except ca_errors.CAError as e:
            self.raise_certificate_operation_exception(func_name, e)

    def create_ca(self, dn):
        """Create CA with the given DN.

        New CA is issued by IPA CA.  Nested sub-CAs and unrelated
        root CAs are not yet supported.

        Return the (parsed) JSON response from server.

        """
        if not isinstance(dn, DN):
            raise TypeError(TYPE_ERROR % ('dn', DN, dn, type(dn)))

        try:
            authorities = self.client.list_authorities()
        except ca_errors.CAError as e:
            self.raise_certificate_operation_exception('create_ca', e)

        host_ca = None
        for ca in authorities:
            if ca.get('isHostAuthority'):
                host_ca = ca
                break

        if not host_ca:
            logger.debug('No host ca found')
            raise errors.NotFound(
                reason=("No host ca found")
            )

        try:
            subca = self.client.create_authority(
                dn, host_ca.get('id'), description=str(dn))
        except ca_errors.CAError as e:
            self.raise_certificate_operation_exception(
                'create_ca', e)

        newca = self._get_ca(subca.get('id'), 'create_ca')
        response = dict()
        response['id'] = subca.get('id')
        response['issuerDN'] = host_ca.get('dn')
        response['dn'] = newca.get('dn')
        return response

    def read_ca(self, ca_id):
        subca = self._get_ca(ca_id, 'read_ca')

        # reformat the response to what IPA expects
        response = dict()
        response['id'] = subca.get('id')
        response['issuerDN'] = subca.get('issuerDN')
        response['dn'] = subca.get('dn')
        response['enabled'] = subca.get('enabled')

        return response

    def read_ca_cert(self, ca_id):
        subca = self._get_ca(ca_id, 'read_ca_cert')
        try:
            der = self.client.get_authority_cert(subca.get('id'))
            # validate the certificate like 4.13.4 did when loading it
            cert = x509.load_der_x509_certificate(der)
        except (ca_errors.CAError, ValueError) as e:
            self.raise_certificate_operation_exception(
                'read_ca_cert', e)
        return cert.public_bytes(x509.Encoding.DER)

    def read_ca_chain(self, ca_id):
        subca = self._get_ca(ca_id, 'read_ca_chain')
        try:
            chain = self.client.get_authority_chain(subca.get('id'))
        except ca_errors.CAError as e:
            self.raise_certificate_operation_exception(
                'read_ca_chain', e)
        return chain

    def disable_ca(self, ca_id):
        subca = self._get_ca(ca_id, 'disable_ca')
        try:
            self.client.disable_authority(subca.get('id'))
        except ca_errors.CAError as e:
            self.raise_certificate_operation_exception(
                'disable_ca', e)

    def enable_ca(self, ca_id):
        subca = self._get_ca(ca_id, 'enable_ca')
        try:
            self.client.enable_authority(subca.get('id'))
        except ca_errors.CAError as e:
            self.raise_certificate_operation_exception(
                'enable_ca', e)

    def delete_ca(self, ca_id):
        subca = self._get_ca(ca_id, 'delete_ca')
        try:
            self.client.delete_authority(subca.get('id'))
        except ca_errors.CAError as e:
            self.raise_certificate_operation_exception(
                'delete_ca', e)


@register()
class ra_securitydomain(APIClient):
    """
    Security domain management backend plugin.

    Dogtag handles the creation of securitydomain entries
    we need to clean them up when an IPA server is removed.
    """

    def delete_domain(self, hostname, type):
        """
        Delete a security domain

        A host without an entry for *type* (a server without KRA, or one
        removed before) is not an error.
        """
        try:
            self.client.remove_security_domain_host(
                type.lower(), hostname, 443)
        except ca_errors.PKIException as e:
            if not (isinstance(e, ca_errors.ResourceNotFoundException) or
                    e.code == 404):
                raise ca_client.ipa_error(e, 'delete_domain') from None
            logger.debug('%s %s is not in the security domain', type,
                         hostname)
        except ca_errors.CAError as e:
            # server_del turns this into a ServerRemovalWarning; the message
            # is the requests.HTTPError text 4.13.4 showed
            raise ca_client.ipa_error(e, 'delete_domain') from None
