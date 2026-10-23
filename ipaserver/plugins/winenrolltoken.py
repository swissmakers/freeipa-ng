#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

import datetime
import logging
import uuid

from ipalib import api, errors
from ipalib import Bool, DateTime, Int, Str
from ipalib import _, ngettext
from ipalib.plugable import Registry
from ipalib.request import context
from ipalib.util import validate_hostname
from ipapython.dn import DN

from . import winbase
from . import wincrypto
from .baseldap import (
    LDAPObject,
    LDAPCreate,
    LDAPDelete,
    LDAPRetrieve,
    LDAPSearch,
)
from .host import NOT_MEMBEROF_IPASERVERS
from .winconfig import get_private_key

__doc__ = _("""
Windows enrollment tokens

An enrollment token lets fng-agent enroll new Windows hosts without an
administrator: it is a short-lived JWS signed by the realm enrollment key
and registered in LDAP.  A token names one exact host name, or allows any
host name one label below the given realm domains.  It can be used a fixed
number of times (default once), never re-keys an existing host, and can
add the new hosts to host groups the minting administrator may manage.

The token is displayed only once, when it is created.  Only its digest is
stored; delete the token entry to revoke it.  Tokens are redeemed only on
the server that created them.

The msiexec command shown with a new token never contains the token: it
reads the token from C:\\ProgramData\\FreeIPA-ng\\Bootstrap\\enroll.jws, which
the agent deletes after reading it.  Write the token to that file first
(replace TOKEN with the token value), readable only by SYSTEM and
Administrators.

cmd.exe:
  set D=C:\\ProgramData\\FreeIPA-ng\\Bootstrap
  mkdir %D%
  icacls %D% /grant:r Administrators:(OI)(CI)F SYSTEM:(OI)(CI)F
  icacls %D% /inheritance:r
  echo TOKEN> %D%\\enroll.jws

PowerShell:
  $d = 'C:\\ProgramData\\FreeIPA-ng\\Bootstrap'
  New-Item -ItemType Directory -Force $d
  icacls $d /grant:r 'Administrators:(OI)(CI)F' 'SYSTEM:(OI)(CI)F'
  icacls $d /inheritance:r
  Set-Content -NoNewline -Encoding ASCII -Path "$d\\enroll.jws" -Value 'TOKEN'

Install-FngAgent.ps1 -Token does the same with a temporary file.

Host classes (--userclass) become the userClass values of the enrolled
hosts.  Setting them requires write access to userClass of Windows hosts
(for example members of admins, or of a role with the Host Administrators
privilege).  Automember host rules apply to token-enrolled hosts: a rule
with a userClass or host name condition adds the enrolled host to its
host group, independent of the --hostgroup values of the token.

EXAMPLES:

 Create a token for one host:
   ipa winenrolltoken-add --fqdn=ws042.example.com

 Create a token for 25 workstations, valid for 3 days:
   ipa winenrolltoken-add --domain=example.com --max-uses=25 \\
       --lifetime=72 --hostgroup=windows-workstations

 List tokens that still have uses left:
   ipa winenrolltoken-find --exhausted=FALSE --expired=FALSE

 Revoke a token:
   ipa winenrolltoken-del 2f1c6c1e-6c55-4d6a-9d73-0b3c9c3f6a10
""")

logger = logging.getLogger(__name__)

register = Registry()

topic = 'windows'

CLEANUP_AFTER = datetime.timedelta(days=7)
DEFAULT_LIFETIME_HOURS = 24

#: file the msiexec command reads the token from (MSI property
#: ENROLL_TOKEN_FILE, design 13.15); the agent deletes it after reading
TOKEN_FILE = r'C:\ProgramData\FreeIPA-ng\Bootstrap\enroll.jws'
MSIEXEC_COMMAND = ('msiexec /i fng-agent-x64.msi /qn ENROLL_URL={url} '
                   'ENROLL_TOKEN_FILE={token_file} CA_SHA256={ca}')

_TOKEN_ATTRS = [
    'cn', 'description', 'fngwinenrolltokensubject', 'associateddomain',
    'fngwinenrolltokenexpiry', 'fngwinenrolltokenmaxuses',
    'fngwinenrolltokenusesleft', 'fngwinenrolltokenserver',
    'fngwinenrolltokencreator', 'fngwinenrolltokenhostgroup',
    'fngwinenrolltokenredeemed', 'userclass',
]


def validate_subject(ugettext, value):
    try:
        validate_hostname(value, check_fqdn=True)
    except ValueError as e:
        return str(e)
    if '.' not in value:
        return _('must be a fully qualified host name')
    return None


def validate_domain(ugettext, value):
    try:
        validate_hostname(value, check_fqdn=False)
    except ValueError as e:
        return str(e)
    return None


def hostgroup_dn(name):
    return DN(('cn', name), api.env.container_hostgroup, api.env.basedn)


def hostgroup_name(dn):
    return str(DN(dn)[0].value)


def msiexec_command(url, ca_hex):
    """The msiexec command for a new token; it never contains the token."""
    return MSIEXEC_COMMAND.format(url=url, token_file=TOKEN_FILE, ca=ca_hex)


def _representative_host(ldap):
    """A host entry whose effective rights stand for a new Windows host.

    389-ds cannot evaluate attribute rights on a template entry of an
    auxiliary object class (``fngWindowsHost`` and ``ipaHost`` are
    auxiliary: the template carries ``objectClass: top`` only and every
    attribute right is ``none``, even for admins), so the check uses an
    existing host that is not an IPA server: a Windows host if there is
    one, otherwise any other host.  Returns its DN or None.
    """
    base = DN(api.env.container_host, api.env.basedn)
    for objectclass in (winbase.OC_WINDOWS_HOST, 'ipahost'):
        flt = '(&(objectclass=%s)%s)' % (objectclass, NOT_MEMBEROF_IPASERVERS)
        try:
            entries, _truncated = ldap.find_entries(
                flt, [''], base, scope=ldap.SCOPE_ONELEVEL, size_limit=1)
        except errors.NotFound:
            continue
        if entries:
            return entries[0].dn
    return None


def can_set_windows_host_userclass(ldap):
    """True if the caller may write userClass of Windows hosts.

    A token's host classes become the userClass of the hosts it enrolls,
    and automember rules on userClass can put those hosts into host groups
    (design 19.6), so ``--userclass`` needs the same right as setting
    userClass on a Windows host directly: members of admins (the "Admin
    can manage any entry" ACI) have it; anyone else needs write access to
    userClass of an existing non-server host entry (a Windows host when
    one exists), checked with the effective rights of the caller.
    """
    try:
        bound_dn = DN(ldap.conn.whoami_s()[4:])
    except Exception:  # pylint: disable=broad-except
        return False
    if bound_dn == DN(('cn', 'Directory Manager')):
        return True
    admins = DN(('cn', 'admins'), api.env.container_group, api.env.basedn)
    try:
        caller = ldap.get_entry(bound_dn, ['memberof'])
    except errors.NotFound:
        return False
    if any(DN(group) == admins for group in caller.get('memberof', [])):
        return True
    dn = _representative_host(ldap)
    if dn is None:
        return False
    return ldap.can_write(dn, 'userclass')


def entry_claims(entry):
    """Claims of a token entry in the form they appear in the token."""
    expiry = winbase.single(entry, 'fngwinenrolltokenexpiry')
    return {
        'sub': str(winbase.single(entry, 'fngwinenrolltokensubject', '')),
        'dom': sorted(str(d).lower() for d in entry.get('associateddomain',
                                                        [])),
        'exp': wincrypto.to_epoch(expiry) if expiry else None,
        'max': winbase.as_int(winbase.single(entry,
                                             'fngwinenrolltokenmaxuses')),
        'srv': str(winbase.single(entry, 'fngwinenrolltokenserver', '')),
        'ucl': sorted(str(u) for u in entry.get('userclass', [])),
        'hg': sorted(hostgroup_name(d).lower() for d in entry.get(
            'fngwinenrolltokenhostgroup', [])),
    }


def claims_match_entry(claims, entry):
    """True if the LDAP entry agrees with the token claims (LDAP wins)."""
    expected = entry_claims(entry)
    actual = {
        'sub': claims['sub'],
        'dom': sorted(d.lower() for d in claims['dom']),
        'exp': claims['exp'],
        'max': claims['max'],
        'srv': claims['srv'],
        'ucl': sorted(claims['ucl']),
        'hg': sorted(h.lower() for h in claims['hg']),
    }
    return expected == actual


def fqdn_allowed(fqdn, subject, domains):
    """Token FQDN rule (design 7.3.3)."""
    fqdn = fqdn.lower()
    if subject != '*':
        return fqdn == subject.lower()
    for d in domains:
        d = d.lower()
        if fqdn.endswith('.' + d) and '.' not in fqdn[:-len(d) - 1]:
            return True
    return False


@register()
class winenrolltoken(LDAPObject):
    """
    Windows enrollment token object.
    """
    container_dn = winbase.CONTAINER_WINENROLLTOKEN
    object_name = _('Windows enrollment token')
    object_name_plural = _('Windows enrollment tokens')
    object_class = ['top', 'fngwinenrolltoken']
    permission_filter_objectclasses = ['fngwinenrolltoken']
    default_attributes = list(_TOKEN_ATTRS)
    search_attributes = ['cn', 'description', 'fngwinenrolltokensubject',
                         'associateddomain']
    managed_permissions = {
        'System: Read Windows Enrollment Tokens': {
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': set(_TOKEN_ATTRS) | {
                'objectclass', 'fngwinenrolltokendigest'},
            'default_privileges': {'Windows Enrollment Administrators',
                                   'Windows Enrollment Agent'},
        },
        'System: Add Windows Enrollment Tokens': {
            'ipapermright': {'add'},
            'default_privileges': {'Windows Enrollment Administrators'},
        },
        'System: Remove Windows Enrollment Tokens': {
            'ipapermright': {'delete'},
            'default_privileges': {'Windows Enrollment Administrators'},
        },
        'System: Consume Windows Enrollment Tokens': {
            'ipapermright': {'write'},
            'ipapermdefaultattr': {'fngwinenrolltokenusesleft',
                                   'fngwinenrolltokenredeemed'},
            'default_privileges': {'Windows Enrollment Agent'},
        },
    }

    label = _('Windows Enrollment Tokens')
    label_singular = _('Windows Enrollment Token')

    takes_params = (
        Str('cn',
            cli_name='jti',
            label=_('Token ID'),
            primary_key=True,
            flags=['optional_create'],
        ),
        Str('description?',
            cli_name='desc',
            label=_('Description'),
        ),
        Str('fngwinenrolltokensubject?', validate_subject,
            cli_name='fqdn',
            label=_('Host name'),
            doc=_('The only host name the token may enroll'),
            normalizer=lambda value: value.lower(),
        ),
        Str('associateddomain*', validate_domain,
            cli_name='domain',
            label=_('Domains'),
            doc=_('Realm domains; the token enrolls any host name one label '
                  'below them'),
            normalizer=lambda value: value.lower(),
        ),
        DateTime('fngwinenrolltokenexpiry?',
                 label=_('Expires'),
                 flags=['no_create', 'no_update', 'no_search'],
        ),
        Int('fngwinenrolltokenmaxuses?',
            cli_name='max_uses',
            label=_('Maximum uses'),
            minvalue=1,
            maxvalue=1000,
        ),
        Int('fngwinenrolltokenusesleft?',
            label=_('Uses left'),
            flags=['no_create', 'no_update', 'no_search'],
        ),
        Str('fngwinenrolltokenserver?',
            label=_('Home server'),
            flags=['no_create', 'no_update'],
        ),
        Str('fngwinenrolltokencreator?',
            label=_('Created by'),
            flags=['no_create', 'no_update'],
        ),
        Str('fngwinenrolltokenredeemed*',
            label=_('Redeemed'),
            flags=['no_create', 'no_update', 'no_search'],
        ),
        Str('fngwinenrolltokenhostgroup*',
            label=_('Host group DNs'),
            flags=['no_create', 'no_update', 'no_search', 'no_option',
                   'no_output'],
        ),
        Str('userclass*',
            cli_name='userclass',
            label=_('Host classes'),
            doc=_('userClass values of the enrolled hosts (requires write '
                  'access to userClass of Windows hosts; automember host '
                  'rules apply to the enrolled hosts)'),
        ),
    )

    def format_entry(self, entry_attrs):
        groups = entry_attrs.pop('fngwinenrolltokenhostgroup', None) or []
        if groups:
            entry_attrs['hostgroup'] = [hostgroup_name(g) for g in groups]
        entry_attrs.pop('fngwinenrolltokendigest', None)


token_output_params = (
    Str('hostgroup', label=_('Host groups')),
    Str('token', label=_('Token')),
    Str('expires', label=_('Expires')),
    Str('server', label=_('Enrollment server')),
    Str('enroll_url', label=_('Enrollment URL')),
    Str('ca_sha256', label=_('CA certificate SHA-256')),
    Str('msiexec_command', label=_('msiexec command')),
)


@register()
class winenrolltoken_add(LDAPCreate):
    __doc__ = _('Create a Windows enrollment token.')

    msg_summary = _('Added Windows enrollment token "%(value)s"')
    has_output_params = LDAPCreate.has_output_params + token_output_params
    takes_options = LDAPCreate.takes_options + (
        Int('lifetime?',
            label=_('Lifetime (hours)'),
            doc=_('Validity of the token in hours (default 24)'),
            minvalue=1,
            maxvalue=2160,
        ),
        Str('hostgroup*',
            cli_name='hostgroup',
            label=_('Host groups'),
            doc=_('Host groups the enrolled hosts are added to'),
        ),
    )

    def execute(self, cn=None, **options):
        if cn is None:
            cn = str(uuid.uuid4())
        else:
            try:
                cn = str(uuid.UUID(cn))
            except ValueError:
                raise errors.ValidationError(
                    name='jti', error=_('must be a UUID'))
        return super(winenrolltoken_add, self).execute(cn, **options)

    def pre_callback(self, ldap, dn, entry_attrs, attrs_list, *keys,
                     **options):
        assert isinstance(dn, DN)
        jti = keys[-1]
        subject = winbase.single(entry_attrs, 'fngwinenrolltokensubject')
        domains = sorted({str(d).lower() for d in entry_attrs.get(
            'associateddomain', [])})
        if bool(subject) == bool(domains):
            raise errors.MutuallyExclusiveError(
                reason=_('exactly one of --fqdn and --domain is required'))
        if domains:
            allowed = set(winbase.realm_domains(ldap))
            for d in domains:
                if d not in allowed:
                    raise errors.ValidationError(
                        name='domain', error=_('%s is not a realm domain') % d)
            entry_attrs['fngwinenrolltokensubject'] = ['*']
            entry_attrs['associateddomain'] = domains
            subject = '*'
        cfg = winbase.load_config(ldap)
        lifetime = options.get('lifetime') or DEFAULT_LIFETIME_HOURS
        if lifetime > cfg['fngwintokenmaxlifetime']:
            raise errors.ValidationError(
                name='lifetime',
                error=_('at most %d hours (winconfig token_max_lifetime)') %
                cfg['fngwintokenmaxlifetime'])
        max_uses = winbase.as_int(winbase.single(
            entry_attrs, 'fngwinenrolltokenmaxuses'), 1)
        now = wincrypto.utcnow()
        expiry = now + datetime.timedelta(hours=lifetime)

        hostgroups = []
        for name in options.get('hostgroup') or []:
            hg = hostgroup_dn(name.lower())
            try:
                ldap.get_entry(hg, [''])
            except errors.NotFound:
                raise errors.NotFound(reason=_('%s: host group not found') %
                                      name)
            if not ldap.can_write(hg, 'member'):
                raise errors.ACIError(info=_(
                    'insufficient access to add members to host group %s') %
                    name)
            hostgroups.append(hg)

        userclass = sorted(str(u) for u in entry_attrs.get('userclass', []))
        if userclass and not can_set_windows_host_userclass(ldap):
            raise errors.ACIError(info=_(
                'insufficient access to set userClass on Windows hosts; '
                '--userclass requires write access to the userClass '
                'attribute of Windows hosts'))

        principal = winbase.caller_principal()
        entry_attrs['fngwinenrolltokenmaxuses'] = [max_uses]
        entry_attrs['fngwinenrolltokenusesleft'] = [max_uses]
        entry_attrs['fngwinenrolltokenexpiry'] = [expiry]
        entry_attrs['fngwinenrolltokenserver'] = [api.env.host]
        entry_attrs['fngwinenrolltokencreator'] = [str(principal)]
        # only the host groups checked above, never --setattr/--addattr
        if hostgroups:
            entry_attrs['fngwinenrolltokenhostgroup'] = hostgroups
        else:
            entry_attrs.pop('fngwinenrolltokenhostgroup', None)

        certs = winbase.ca_certificates(ldap)
        ca_hex = winbase.ca_sha256(certs)
        if not ca_hex:
            raise errors.NotFound(reason=_('the IPA CA certificate is not '
                                           'available'))
        claims = {
            'iss': 'https://%s/ipa' % api.env.host,
            'srv': api.env.host,
            'aud': wincrypto.TOKEN_AUD,
            'jti': jti,
            'iat': wincrypto.to_epoch(now),
            'nbf': wincrypto.to_epoch(now),
            'exp': wincrypto.to_epoch(expiry),
            'realm': api.env.realm,
            'sub': subject,
            'dom': domains,
            'max': max_uses,
            'ucl': userclass,
            'hg': sorted(hostgroup_name(h).lower() for h in hostgroups),
            'ca': 'sha256:%s' % ca_hex,
        }
        # Signing needs the private key (ACI A1): fng-winenroll reads it.
        # The caller adds the entry itself, including the digest, so the
        # ACI on add is the authorization (design 7.3.3).
        with winbase.privileged_ldap() as priv:
            kid = winbase.load_config(priv).get('fngwinenrollkeyid')
            key = None
            if kid:
                try:
                    key = get_private_key(priv, kid,
                                          wincrypto.KEY_PURPOSE_ENROLL)
                except (errors.NotFound, wincrypto.CryptoError):
                    key = None
            if key is None:
                logger.error('winenrolltoken: no usable enrollment signing '
                             'key (kid %s)', kid)
                raise errors.NotFound(reason=_(
                    'the enrollment signing key is missing; run '
                    'ipa-server-upgrade or winconfig-mod '
                    '--rotate-enrollment-key'))
            token = wincrypto.sign_token(key, claims)
        entry_attrs['fngwinenrolltokendigest'] = [
            wincrypto.token_digest(token)]
        context.fng_enroll_token = dict(token=token, expiry=expiry,
                                        ca=ca_hex)
        self._cleanup(ldap, now)
        logger.info('winenrolltoken: minted jti=%s kid=%s sub=%s max=%d '
                    'by %s', jti, kid, subject, max_uses, principal)
        return dn

    def _cleanup(self, ldap, now):
        """Delete tokens expired for more than 7 days, as the caller."""
        cutoff = (now - CLEANUP_AFTER).strftime('%Y%m%d%H%M%SZ')
        base = DN(self.obj.container_dn, api.env.basedn)
        try:
            entries, _truncated = ldap.find_entries(
                '(&(objectclass=fngwinenrolltoken)'
                '(fngwinenrolltokenexpiry<=%s))' % cutoff, [''], base,
                scope=ldap.SCOPE_ONELEVEL, size_limit=100)
        except (errors.NotFound, errors.LimitsExceeded):
            return
        except errors.PublicError:
            return
        for entry in entries:
            try:
                ldap.delete_entry(entry.dn)
            except errors.PublicError:
                pass

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        state = context.__dict__.pop('fng_enroll_token', None)
        self.obj.format_entry(entry_attrs)
        if state:
            token = state['token']
            entry_attrs['token'] = token
            entry_attrs['expires'] = wincrypto.rfc3339(state['expiry'])
            entry_attrs['server'] = api.env.host
            url = 'https://%s/ipa/session/winjoin' % api.env.host
            entry_attrs['enroll_url'] = url
            entry_attrs['ca_sha256'] = state['ca']
            # the token is in the output exactly once (design 19.6)
            entry_attrs['msiexec_command'] = msiexec_command(url,
                                                             state['ca'])
        return dn


@register()
class winenrolltoken_del(LDAPDelete):
    __doc__ = _('Delete (revoke) Windows enrollment tokens.')

    msg_summary = _('Deleted Windows enrollment token "%(value)s"')


@register()
class winenrolltoken_find(LDAPSearch):
    __doc__ = _('Search for Windows enrollment tokens.')

    msg_summary = ngettext(
        '%(count)d Windows enrollment token matched',
        '%(count)d Windows enrollment tokens matched', 0
    )
    takes_options = LDAPSearch.takes_options + (
        Bool('expired?',
             label=_('Expired'),
             doc=_('Only expired (TRUE) or valid (FALSE) tokens'),
        ),
        Bool('exhausted?',
             label=_('Exhausted'),
             doc=_('Only tokens without (TRUE) or with (FALSE) uses left'),
        ),
    )
    has_output_params = LDAPSearch.has_output_params + (
        Str('hostgroup', label=_('Host groups')),
    )

    def pre_callback(self, ldap, filter, attrs_list, base_dn, scope, *args,
                     **options):
        now = wincrypto.utcnow().strftime('%Y%m%d%H%M%SZ')
        extra = []
        expired = options.get('expired')
        if expired is True:
            extra.append('(fngwinenrolltokenexpiry<=%s)' % now)
        elif expired is False:
            extra.append('(!(fngwinenrolltokenexpiry<=%s))' % now)
        exhausted = options.get('exhausted')
        if exhausted is True:
            extra.append('(fngwinenrolltokenusesleft<=0)')
        elif exhausted is False:
            extra.append('(fngwinenrolltokenusesleft>=1)')
        if extra:
            filter = ldap.combine_filters([filter] + extra, ldap.MATCH_ALL)
        return (filter, base_dn, scope)

    def post_callback(self, ldap, entries, truncated, *args, **options):
        for entry in entries:
            self.obj.format_entry(entry)
        return truncated


@register()
class winenrolltoken_show(LDAPRetrieve):
    __doc__ = _('Display a Windows enrollment token (never the token '
                'itself).')

    has_output_params = LDAPRetrieve.has_output_params + (
        Str('hostgroup', label=_('Host groups')),
    )

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        self.obj.format_entry(entry_attrs)
        return dn
