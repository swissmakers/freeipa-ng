#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

import json
import logging

from ipalib import api, errors, output
from ipalib import Command, Flag, Password, Str, StrEnum
from ipalib import _
from ipalib.backend import Backend
from ipalib.plugable import Registry
from ipalib.request import context
from ipalib.util import (
    hostname_validator,
    normalize_hostname,
    validate_hostname,
)
from ipapython.dn import DN
from ipapython.ipaldap import LDAPClient
from ipapython.version import VERSION

from . import winbase
from . import wincrypto
from .wincheckin import check_realm_enctypes
from .winconfig import get_public_key
from .winenrolltoken import (
    claims_match_entry,
    fqdn_allowed,
    hostgroup_name,
)

__doc__ = _("""
Windows host enrollment

winjoin enrolls a Windows machine as a Kerberos realm member: it sets the
host keys from the machine password chosen by fng-agent (aes-sha1 only),
records the inventory and returns the realm data the agent needs.

The agent authenticates with the host's one-time password or a single-use
enrollment token on /ipa/session/winjoin, or with an administrator's
Kerberos ticket on /ipa/json.  The command is not available on the command
line.
""")

logger = logging.getLogger(__name__)

register = Registry()

topic = 'windows'

MAX_BODY = 64 * 1024

#: error names and codes of the session endpoint (design 7.3.7)
WINJOIN_ERRORS = {
    'InvalidCredentials': 4701,
    'TokenExpired': 4702,
    'TokenConsumed': 4703,
    'TokenWrongServer': 4704,
    'HostExists': 4705,
    'HostNotEnrollable': 4706,
    'NotAllowedByToken': 4707,
    'RealmEnctypes': 4708,
    'ValidationError': 3009,
    'InternalError': 903,
}

_PARAMS = ('fqdn', 'netbios_name', 'device_id', 'os_version', 'os_build',
           'edition', 'arch', 'agent_version', 'macaddress',
           'machine_password')

_TOKEN_ATTRS = ['cn', 'fngwinenrolltokensubject', 'associateddomain',
                'fngwinenrolltokenexpiry', 'fngwinenrolltokenmaxuses',
                'fngwinenrolltokenusesleft', 'fngwinenrolltokenserver',
                'fngwinenrolltokendigest', 'fngwinenrolltokenhostgroup',
                'userclass']


class WinJoinError(Exception):
    """An error of the session endpoint with a name from WINJOIN_ERRORS."""

    def __init__(self, error_name, message, **data):
        super(WinJoinError, self).__init__(message)
        assert error_name in WINJOIN_ERRORS
        self.name = error_name
        self.message = message
        self.data = data


class WinJoinAuth:
    """Result of the session endpoint's authentication, passed to the
    command through ``context.fng_winjoin_auth`` (never from the wire).

    The command records its progress in ``created`` (this request added
    the host entry) and ``keyed`` (the host keys were set), so that a failed
    token redemption removes only the entry it created and never refunds a
    use that already produced an enrolled host (design 7.3.4 step 8).
    """

    def __init__(self, kind, jti=None, hostgroups=(), userclass=()):
        assert kind in ('otp', 'token')
        self.kind = kind
        self.jti = jti
        self.hostgroups = list(hostgroups)
        self.userclass = list(userclass)
        self.created = False
        self.keyed = False


def _fail(kind, error_name, message, std_error, **data):
    """Raise the session error for session paths, an ipalib error for the
    admin path."""
    if kind == 'admin':
        raise std_error
    raise WinJoinError(error_name, message, **data)


def _has_keys(entry):
    # krbLastPwdChange is set with the keys and removed with them
    # (host-disable), and is readable by every authenticated caller
    return bool(entry.get('krblastpwdchange'))


@register()
class winjoin(Command):
    __doc__ = _('Enroll a Windows host (used by fng-agent).')

    NO_CLI = True

    takes_args = (
        Str('fqdn', hostname_validator,
            cli_name='hostname',
            label=_('Host name'),
            normalizer=normalize_hostname,
        ),
    )
    takes_options = (
        Str('netbios_name?',
            label=_('NetBIOS name'),
            normalizer=lambda value: value.upper(),
        ),
        Str('device_id', label=_('Device ID'), maxlength=64),
        Str('os_version?', label=_('OS version'), maxlength=256),
        Str('os_build?', label=_('OS build'), maxlength=64),
        Str('edition?', label=_('Edition'), maxlength=64),
        StrEnum('arch?', label=_('Architecture'),
                values=winbase.ARCHITECTURES),
        Str('agent_version?', label=_('Agent version'), maxlength=64),
        Str('macaddress*',
            label=_('MAC address'),
            normalizer=lambda value: value.upper(),
            pattern=r'^([a-fA-F0-9]{2}[:|\-]?){5}[a-fA-F0-9]{2}$',
            pattern_errmsg='Must be of the form HH:HH:HH:HH:HH:HH',
        ),
        Password('machine_password?',
                 label=_('Machine password'),
        ),
        Flag('rejoin',
             label=_('Re-join'),
             doc=_('Re-key an enrolled Windows host (administrators only)'),
        ),
    )
    has_output = (
        output.Output('result', dict, _('Enrollment result')),
    )

    def execute(self, fqdn, **options):
        auth = getattr(context, 'fng_winjoin_auth', None)
        if auth is None:
            principal = winbase.require_user_caller()
            kind = 'admin'
            via = 'admin:%s' % principal
        else:
            kind = auth.kind
            via = 'otp' if kind == 'otp' else 'token:%s' % auth.jti
        if options.get('rejoin') and kind != 'admin':
            raise WinJoinError('ValidationError', 'rejoin is only allowed '
                               'for administrators', name='rejoin',
                               error='not allowed')
        if '.' not in fqdn:
            _fail(kind, 'ValidationError', 'a fully qualified host name is '
                  'required', errors.ValidationError(
                      name='fqdn', error=_('must be fully qualified')),
                  name='fqdn', error='must be fully qualified')
        macs = options.get('macaddress') or []
        if len(macs) > 16:
            _fail(kind, 'ValidationError', 'at most 16 MAC addresses',
                  errors.ValidationError(name='macaddress',
                                         error=_('at most 16 values')),
                  name='macaddress', error='at most 16 values')
        # IA5 attributes are checked before anything is written: a value
        # the directory rejects must not fail the enrollment after the keys
        # were set (design 7.3.4 step 8)
        for opt in winbase.IA5_INVENTORY_OPTIONS:
            try:
                winbase.validate_ia5(options.get(opt), opt)
            except ValueError as e:
                _fail(kind, 'ValidationError', str(e),
                      errors.ValidationError(name=opt, error=str(e)),
                      name=opt, error=str(e))
        password = options.get('machine_password')
        generated = password is None
        if generated:
            password = winbase.generate_machine_password()
        else:
            try:
                winbase.validate_machine_password(password)
            except ValueError as e:
                _fail(kind, 'ValidationError', str(e),
                      errors.ValidationError(name='machine_password',
                                             error=str(e)),
                      name='machine_password', error=str(e))

        ldap = self.api.Backend.ldap2
        dn = winbase.host_dn(fqdn)
        with winbase.privileged_ldap() as priv:
            cfg = winbase.load_config(priv)
            try:
                check_realm_enctypes(priv, cfg['fngwinenctypes'])
            except errors.ValidationError as e:
                _fail(kind, 'RealmEnctypes', str(e.error), e)

        attrs = ['objectclass', 'fngwinnetbiosname', 'krblastpwdchange',
                 'krbprincipalname', 'krbcanonicalname', 'ipauniqueid']
        netbios = options.get('netbios_name')
        if kind == 'token':
            # A token holder may only claim the short-name SPNs of the name
            # the token authorizes (prepare_token checks this before the
            # token is consumed; repeated here as defence in depth).
            expected = winbase.default_netbios_name(fqdn)
            if expected is None or (netbios is not None and
                                    netbios != expected):
                raise WinJoinError('NotAllowedByToken', 'the NetBIOS name '
                                   'must be the first label of the host '
                                   'name', name='netbios_name')
            netbios = expected
            create = dict(force=True, fngwinnetbiosname=netbios)
            if auth.userclass:
                create['userclass'] = auth.userclass
            self.api.Command.winhost_add(fqdn, **create)
            auth.created = True
            entry = ldap.get_entry(dn, attrs)
        else:
            try:
                entry = ldap.get_entry(dn, attrs)
            except errors.NotFound:
                if kind == 'otp':
                    raise WinJoinError('InvalidCredentials',
                                       'invalid credentials')
                create = dict(force=True)
                if netbios:
                    create['fngwinnetbiosname'] = netbios
                self.api.Command.winhost_add(fqdn, **create)
                entry = ldap.get_entry(dn, attrs)
            else:
                ocs = {o.lower() for o in entry.get('objectclass', [])}
                if winbase.OC_WINDOWS_HOST not in ocs:
                    _fail(kind, 'HostNotEnrollable',
                          'the host is not a Windows host',
                          errors.ValidationError(
                              name='fqdn',
                              error=_('the host exists but is not a Windows '
                                      'host')))
                if _has_keys(entry):
                    if kind == 'otp':
                        raise WinJoinError('HostNotEnrollable',
                                           'the host is already enrolled')
                    if not options.get('rejoin'):
                        raise errors.DuplicateEntry(message=_(
                            'the Windows host is already enrolled; use '
                            'rejoin to re-key it'))
        stored_netbios = winbase.single(entry, 'fngwinnetbiosname')
        if netbios and stored_netbios and netbios != str(stored_netbios):
            _fail(kind, 'ValidationError', 'netbios_name does not match the '
                  'host entry', errors.ValidationError(
                      name='netbios_name',
                      error=_('does not match the host entry (%s)') %
                      stored_netbios),
                  name='netbios_name', error='does not match the host entry')
        netbios = str(stored_netbios or netbios or '')

        canonical = 'host/%s@%s' % (fqdn, api.env.realm)
        try:
            kvno, enctypes = winbase.set_keys_from_password(
                ldap, canonical, password, cfg['fngwinenctypes'])
        except errors.ACIError:
            _fail(kind, 'InternalError', 'not allowed to set the host keys',
                  errors.ACIError(info=_('not allowed to set the keys of '
                                         'this host')))
        except errors.DatabaseError as e:
            logger.error('winjoin: getkeytab for %s failed: %s', fqdn,
                         e.__class__.__name__)
            _fail(kind, 'RealmEnctypes', 'the realm rejected the AES-SHA1 '
                  'keys', e)
        if auth is not None:
            auth.keyed = True

        now = wincrypto.utcnow()
        inventory = {'fngWinDeviceId': [options['device_id']],
                     'fngWinMachinePwdLastSet': [now]}
        for attr, opt in (('fngWinOSBuild', 'os_build'),
                          ('fngWinEdition', 'edition'),
                          ('fngWinAgentVersion', 'agent_version'),
                          ('nsOsVersion', 'os_version'),
                          ('nsHardwarePlatform', 'arch')):
            if options.get(opt):
                inventory[attr] = [options[opt]]
        if macs:
            inventory['macAddress'] = macs
        if kind == 'otp':
            # self-service writes as the host itself
            winbase.replace(ldap, dn, inventory)
        with winbase.privileged_ldap() as priv:
            if kind != 'otp':
                winbase.replace(priv, dn, inventory)
            # the enrollment record is always written by fng-winenroll
            winbase.replace(priv, dn, {'fngWinEnrolledVia': [via]})
            huid = winbase.single(entry, 'ipauniqueid')
            if huid is None:
                huid = winbase.single(priv.get_entry(dn, ['ipauniqueid']),
                                      'ipauniqueid')
            huid = str(huid) if huid else None
            realm = winbase.realm_section(priv, fqdn, netbios, cfg,
                                          huid=huid)
        warnings = []
        if kind == 'token':
            for hg in auth.hostgroups:
                name = hostgroup_name(hg)
                try:
                    res = self.api.Command.hostgroup_add_member(
                        name, host=[fqdn])
                    failed = res.get('failed', {}).get('member', {}).get(
                        'host', [])
                except errors.PublicError as e:
                    failed = [(fqdn, e.__class__.__name__)]
                if failed:
                    logger.warning('winjoin: %s was not added to host group '
                                   '%s', fqdn, name)
                    warnings.append('not added to host group %s' % name)

        principals = [str(p) for p in entry.get('krbprincipalname', [])]
        result = {
            'fqdn': fqdn,
            'netbios_name': netbios,
            'realm': realm['realm'],
            'domain': realm['domain'],
            'realm_domains': realm['realm_domains'],
            'host_principal': canonical,
            'aliases': sorted(p for p in principals if p != canonical),
            'kvno': kvno,
            'enctypes': enctypes,
            'machine_password_last_set': wincrypto.rfc3339(now),
            'servers': realm['servers'],
            'kdcs': realm['kdcs'],
            'kpasswd': realm['kpasswd'],
            'kdc_proxy': realm['kdc_proxy'],
            'ntp': realm['ntp'],
            'ca_chain_pem': realm['ca_chain_pem'],
            'checkin_interval': realm['checkin_interval'],
            'default_logon_domain': realm['default_logon_domain'],
            'realm_flags': realm['realm_flags'],
            'host_ipauniqueid': huid,
            'api_version': winbase.API_VERSION_FOR_AGENT,
            'enrolled_via': kind,
        }
        if warnings:
            result['warnings'] = warnings
        if generated:
            result['machine_password'] = password
        password = None
        logger.info('winjoin: enrolled %s via %s kvno=%d', fqdn,
                    'token' if kind == 'token' else kind, kvno)
        return dict(result=result)


# ---------------------------------------------------------------------------
# Token redemption (design 7.3.4)
# ---------------------------------------------------------------------------

def tokens_base():
    return DN(winbase.CONTAINER_WINENROLLTOKEN, api.env.basedn)


def _consume(priv, dn, uses_left, record):
    winbase.modify(priv, dn, [
        (winbase.MOD_DELETE, 'fngWinEnrollTokenUsesLeft', [uses_left]),
        (winbase.MOD_ADD, 'fngWinEnrollTokenUsesLeft', [uses_left - 1]),
        (winbase.MOD_ADD, 'fngWinEnrollTokenRedeemed', [record]),
    ])


def _refund(priv, dn, uses_left, record):
    try:
        winbase.modify(priv, dn, [
            (winbase.MOD_DELETE, 'fngWinEnrollTokenUsesLeft',
             [uses_left - 1]),
            (winbase.MOD_ADD, 'fngWinEnrollTokenUsesLeft', [uses_left]),
            (winbase.MOD_DELETE, 'fngWinEnrollTokenRedeemed', [record]),
        ])
    except errors.PublicError as e:
        logger.warning('winjoin: token refund failed (%s)',
                       e.__class__.__name__)


def prepare_token(priv, token, params, now):
    """Steps 1-5: verify the token and the request.  Returns
    ``(claims, entry)``; raises WinJoinError."""
    try:
        header = wincrypto.token_header(token)
    except wincrypto.TokenError:
        raise WinJoinError('InvalidCredentials', 'invalid credentials')
    try:
        public = get_public_key(priv, header['kid'],
                                wincrypto.KEY_PURPOSE_ENROLL)
    except (errors.NotFound, wincrypto.CryptoError, ValueError):
        raise WinJoinError('InvalidCredentials', 'invalid credentials')
    try:
        claims = wincrypto.verify_token(token, public, api.env.realm, now)
    except wincrypto.TokenError as e:
        if e.reason == 'expired':
            raise WinJoinError('TokenExpired', 'the token has expired')
        raise WinJoinError('InvalidCredentials', 'invalid credentials')
    # The signature is valid: from here on the jti identifies the token in
    # the outcome log line of every failure (never before verification, so
    # forged tokens cannot inject values into the log).
    context.fng_winjoin_jti = claims['jti']
    if claims['srv'] != api.env.host:
        raise WinJoinError('TokenWrongServer', 'the token must be redeemed '
                           'on its home server', server=claims['srv'])
    try:
        entry = priv.get_entry(DN(('cn', claims['jti']), tokens_base()),
                               _TOKEN_ATTRS)
    except (errors.NotFound, ValueError):
        raise WinJoinError('InvalidCredentials', 'invalid credentials')
    stored = str(winbase.single(entry, 'fngwinenrolltokendigest', ''))
    if not wincrypto.constant_time_equal(stored,
                                         wincrypto.token_digest(token)):
        raise WinJoinError('InvalidCredentials', 'invalid credentials')
    if not claims_match_entry(claims, entry):
        raise WinJoinError('InvalidCredentials', 'invalid credentials')
    expiry = winbase.single(entry, 'fngwinenrolltokenexpiry')
    if expiry is None or wincrypto.to_epoch(expiry) <= wincrypto.to_epoch(
            now) - wincrypto.CLOCK_SKEW:
        raise WinJoinError('TokenExpired', 'the token has expired')
    if winbase.as_int(winbase.single(entry, 'fngwinenrolltokenusesleft'),
                      0) < 1:
        raise WinJoinError('TokenConsumed', 'the token has no uses left')

    fqdn = params['fqdn']
    # Everything the command would reject is checked here, before the token
    # is consumed (design 7.3.4: failures before step 6 leave it unused).
    try:
        validate_hostname(fqdn, check_fqdn=True)
    except ValueError as e:
        raise WinJoinError('ValidationError', str(e), name='fqdn',
                           error=str(e))
    for opt in winbase.IA5_INVENTORY_OPTIONS:
        try:
            winbase.validate_ia5(params.get(opt), opt)
        except ValueError as e:
            raise WinJoinError('ValidationError', str(e), name=opt,
                               error=str(e))
    if winbase.is_reserved_host_name(fqdn):
        raise WinJoinError('NotAllowedByToken', 'this host name is reserved '
                           'for IPA services')
    domains = [str(d).lower() for d in entry.get('associateddomain', [])]
    if claims['sub'] == '*':
        realm_domains = set(winbase.realm_domains(priv))
        if not domains or not set(domains) <= realm_domains:
            raise WinJoinError('NotAllowedByToken', 'the token domains are '
                               'no longer realm domains')
    if not fqdn_allowed(fqdn, claims['sub'], domains):
        raise WinJoinError('NotAllowedByToken', 'the token does not allow '
                           'this host name')
    # The NetBIOS name decides the short-name SPNs (host/<short>,
    # cifs/<short>, ...).  A token only authorizes the name it scopes, so
    # the NetBIOS name must be the first label of that name (the agent's
    # own pre-check); any other value would let the token holder claim the
    # short-name principals of an unrelated machine.
    netbios = winbase.default_netbios_name(fqdn)
    if netbios is None:
        raise WinJoinError('ValidationError', 'the first label of the host '
                           'name is not a valid NetBIOS name',
                           name='netbios_name',
                           error='not a valid NetBIOS name')
    requested = params.get('netbios_name')
    if requested is not None and (not isinstance(requested, str) or
                                  requested.upper() != netbios):
        raise WinJoinError('NotAllowedByToken', 'the NetBIOS name must be the '
                           'first label of the host name')
    try:
        priv.get_entry(winbase.host_dn(fqdn), [''])
    except errors.NotFound:
        pass
    else:
        raise WinJoinError('HostExists', 'the host already exists; tokens '
                           'never re-key existing hosts')
    for hg in entry.get('fngwinenrolltokenhostgroup', []):
        try:
            priv.get_entry(DN(hg), [''])
        except errors.NotFound:
            raise WinJoinError('NotAllowedByToken', 'a host group of the '
                               'token no longer exists')
    return claims, entry


def consume_token(priv, entry, fqdn, now):
    """Step 6: compare-and-swap the use counter.  Returns the counter value
    before consumption and the redemption record."""
    record = '%s %s %s' % (fqdn, now.strftime('%Y%m%d%H%M%SZ'),
                           api.env.host)
    uses = winbase.as_int(winbase.single(entry,
                                         'fngwinenrolltokenusesleft'), 0)
    for _attempt in range(2):
        if uses < 1:
            break
        try:
            _consume(priv, entry.dn, uses, record)
            return uses, record
        except (errors.MidairCollision, errors.DuplicateEntry):
            fresh = priv.get_entry(entry.dn, ['fngwinenrolltokenusesleft'])
            uses = winbase.as_int(winbase.single(
                fresh, 'fngwinenrolltokenusesleft'), 0)
    raise WinJoinError('TokenConsumed', 'the token has no uses left')


@register()
class winjoin_session(Backend):
    """
    Unauthenticated enrollment endpoint /ipa/session/winjoin (OTP or
    enrollment token).
    """
    key = '/session/winjoin'

    def _on_finalize(self):
        super(winjoin_session, self)._on_finalize()
        if 'wsgi_dispatch' in self.api.Backend:
            self.api.Backend.wsgi_dispatch.mount(self, self.key)

    # -- HTTP helpers -------------------------------------------------------

    def _respond(self, start_response, status, result=None, error=None):
        body = {'result': result, 'error': error, 'id': None,
                'principal': None, 'version': str(VERSION)}
        data = json.dumps(body, sort_keys=True).encode('utf-8')
        start_response(status, [
            ('Content-Type', 'application/json; charset=utf-8'),
            ('Cache-Control', 'no-store'),
            ('Content-Length', str(len(data))),
        ])
        return [data]

    def _error(self, start_response, name, message, data=None,
               status='200 OK'):
        return self._respond(start_response, status, error={
            'code': WINJOIN_ERRORS[name], 'name': name, 'message': message,
            'data': data or {}})

    @staticmethod
    def _check_referer(environ):
        from urllib.parse import urlparse
        referer = environ.get('HTTP_REFERER')
        if not referer or referer.count('://') != 1:
            return False
        if api.env.in_tree:
            return True
        try:
            parsed = urlparse(referer)
        except ValueError:
            return False
        return (parsed.scheme == 'https' and
                parsed.hostname == api.env.host and
                (parsed.path == '/ipa' or parsed.path.startswith('/ipa/')))

    def _read_request(self, environ):
        if environ.get('REQUEST_METHOD', '').upper() != 'POST':
            return None, 'HTTP request method must be POST'
        ctype = environ.get('CONTENT_TYPE', '').lower()
        if not ctype.startswith('application/json'):
            return None, 'Content-Type must be application/json'
        try:
            length = int(environ.get('CONTENT_LENGTH') or -1)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            return None, 'request body missing or larger than 64 KiB'
        try:
            body = json.loads(environ['wsgi.input'].read(length).decode(
                'utf-8'))
        except (ValueError, UnicodeDecodeError):
            return None, 'request body is not valid JSON'
        if not isinstance(body, dict):
            return None, 'request body must be an object'
        auth, params = body.get('auth'), body.get('params')
        if not isinstance(auth, dict) or not isinstance(params, dict):
            return None, 'auth and params objects are required'
        if auth.get('type') not in ('otp', 'token'):
            return None, 'auth.type must be otp or token'
        secret = auth.get(auth['type'])
        limit = 256 if auth['type'] == 'otp' else wincrypto.TOKEN_MAX_LENGTH
        if not isinstance(secret, str) or not 0 < len(secret) <= limit:
            return None, 'auth.%s is missing or too long' % auth['type']
        if set(params) - set(_PARAMS):
            return None, 'unknown parameter(s): %s' % ', '.join(
                sorted(set(params) - set(_PARAMS)))
        if not isinstance(params.get('fqdn'), str):
            return None, 'params.fqdn is required'
        version = body.get('version')
        if version is not None and not isinstance(version, str):
            return None, 'version must be a string'
        return (auth['type'], secret, params, version), None

    # -- request handling ---------------------------------------------------

    def __call__(self, environ, start_response):
        remote = environ.get('REMOTE_ADDR', '-')
        if not self._check_referer(environ):
            logger.info('winjoin: rejected request from %s: bad Referer',
                        remote)
            return self._error(start_response, 'InvalidCredentials',
                               'missing or invalid Referer',
                               status='403 Forbidden')
        request, problem = self._read_request(environ)
        if request is None:
            logger.info('winjoin: rejected request from %s: %s', remote,
                        problem)
            return self._error(start_response, 'ValidationError', problem,
                               {'name': 'request', 'error': problem},
                               status='400 Bad Request')
        kind, secret, params, version = request
        params = dict(params)
        params['fqdn'] = normalize_hostname(params['fqdn'])
        fqdn = params['fqdn']
        # the request context outlives a request in the same thread
        context.__dict__.pop('fng_winjoin_jti', None)
        try:
            return self._handle(start_response, remote, kind, fqdn, secret,
                                params, version)
        finally:
            context.__dict__.pop('fng_winjoin_jti', None)

    def _handle(self, start_response, remote, kind, fqdn, secret, params,
                version):
        def jti():
            # set by prepare_token once the token signature is verified
            return getattr(context, 'fng_winjoin_jti', None)

        try:
            if kind == 'otp':
                result = self._otp(fqdn, secret, params, version)
            else:
                result = self._token(fqdn, secret, params, version)
        except WinJoinError as e:
            logger.info('winjoin: kind=%s jti=%s fqdn=%s from=%s: %s',
                        kind, e.data.get('jti', jti()), fqdn, remote, e.name)
            data = {k: v for k, v in e.data.items() if k != 'jti'}
            return self._error(start_response, e.name, e.message, data)
        except errors.ValidationError as e:
            logger.info('winjoin: kind=%s jti=%s fqdn=%s from=%s: '
                        'ValidationError', kind, jti(), fqdn, remote)
            return self._error(start_response, 'ValidationError',
                               str(e), {'name': e.name, 'error': str(e.error)})
        except (errors.ConversionError, errors.RequirementError,
                errors.OptionError) as e:
            logger.info('winjoin: kind=%s jti=%s fqdn=%s from=%s: %s', kind,
                        jti(), fqdn, remote, e.__class__.__name__)
            return self._error(start_response, 'ValidationError', str(e),
                               {'name': getattr(e, 'name', 'params'),
                                'error': str(e)})
        except errors.DuplicateEntry:
            logger.info('winjoin: kind=%s jti=%s fqdn=%s from=%s: HostExists',
                        kind, jti(), fqdn, remote)
            return self._error(start_response, 'HostExists',
                               'the host or one of its principals already '
                               'exists')
        except errors.PublicError as e:
            logger.error('winjoin: kind=%s jti=%s fqdn=%s from=%s: %s', kind,
                         jti(), fqdn, remote, e.__class__.__name__)
            return self._error(start_response, 'InternalError',
                               'internal error')
        except Exception:  # pylint: disable=broad-except
            logger.exception('winjoin: kind=%s jti=%s fqdn=%s from=%s: '
                             'internal error', kind, jti(), fqdn, remote)
            return self._error(start_response, 'InternalError',
                               'internal error')
        logger.info('winjoin: kind=%s jti=%s fqdn=%s from=%s: SUCCESS', kind,
                    jti(), fqdn, remote)
        return self._respond(start_response, '200 OK', result=result)

    def _call_winjoin(self, auth, fqdn, params, version):
        options = {k: v for k, v in params.items() if k != 'fqdn'}
        if version:
            options['version'] = version
        context.fng_winjoin_auth = auth
        try:
            return self.api.Command.winjoin(fqdn, **options)['result']
        finally:
            context.__dict__.pop('fng_winjoin_auth', None)

    def _otp(self, fqdn, otp, params, version):
        dn = winbase.host_dn(fqdn)
        client = LDAPClient(self.api.env.ldap_uri)
        try:
            try:
                client.simple_bind(dn, otp)
            except (errors.PublicError, ValueError):
                raise WinJoinError('InvalidCredentials',
                                   'invalid credentials')
            try:
                entry = client.get_entry(dn, ['objectclass',
                                              'krblastpwdchange',
                                              'fngwinnetbiosname'])
            except errors.NotFound:
                raise WinJoinError('InvalidCredentials',
                                   'invalid credentials')
            ocs = {o.lower() for o in entry.get('objectclass', [])}
            if winbase.OC_WINDOWS_HOST not in ocs or _has_keys(entry):
                raise WinJoinError('HostNotEnrollable', 'the host is not an '
                                   'enrollable Windows host')
            stored = winbase.single(entry, 'fngwinnetbiosname')
            requested = params.get('netbios_name')
            if requested and stored and requested.upper() != str(stored):
                raise WinJoinError('ValidationError', 'netbios_name does not '
                                   'match the host entry',
                                   name='netbios_name',
                                   error='does not match the host entry')
            principal = 'host/%s@%s' % (fqdn, self.api.env.realm)
            with winbase.bound_context(client, principal):
                return self._call_winjoin(WinJoinAuth('otp'), fqdn, params,
                                          version)
        finally:
            try:
                client.unbind()
            except Exception:  # pylint: disable=broad-except
                pass
            client.close()

    def _token(self, fqdn, token, params, version):
        now = wincrypto.utcnow()
        with winbase.privileged_ldap() as priv:
            claims, entry = prepare_token(priv, token, params, now)
            jti = claims['jti']
            uses, record = consume_token(priv, entry, fqdn, now)
        auth = WinJoinAuth('token', jti=jti,
                           hostgroups=[DN(h) for h in entry.get(
                               'fngwinenrolltokenhostgroup', [])],
                           userclass=[str(u) for u in entry.get(
                               'userclass', [])])
        try:
            with winbase.privileged_context():
                result = self._call_winjoin(auth, fqdn, params, version)
        except Exception:
            with winbase.privileged_ldap() as priv:
                keyed = auth.keyed
                if auth.created:
                    keyed = self._cleanup_host(priv, fqdn) or keyed
                if keyed:
                    # The host was enrolled (its keys are set with the
                    # requester's password) before a later step failed: the
                    # use is spent.  Refunding it would let one single-use
                    # token enroll any number of hosts.
                    logger.warning('winjoin: jti=%s: %s was keyed before the '
                                   'failure; the token use is not refunded',
                                   jti, fqdn)
                else:
                    _refund(priv, entry.dn, uses, record)
            raise
        return result

    def _cleanup_host(self, priv, fqdn):
        """Delete the host entry this request created if it has no keys.

        Returns True if the entry still exists with keys (an enrolled
        host), False if it is gone or keyless.
        """
        dn = winbase.host_dn(fqdn)
        try:
            host = priv.get_entry(dn, ['krblastpwdchange', 'objectclass'])
        except errors.NotFound:
            return False
        if _has_keys(host):
            return True
        ocs = {o.lower() for o in host.get('objectclass', [])}
        if winbase.OC_WINDOWS_HOST not in ocs:
            return False
        try:
            priv.delete_entry(dn)
        except errors.PublicError as e:
            logger.warning('winjoin: could not remove the half-created host '
                           '%s (%s)', fqdn, e.__class__.__name__)
        return False
