#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
freeipa-ng Windows integration: per-server setup that an update file cannot
express (doc/ng/windows-design.md, section 5.3).

1. The LDAPI autobind map ``cn=fng-winenroll,cn=auto_bind,cn=config`` maps
   the uid/gid of the local ``ipaapi`` account to the Windows enrollment
   service identity ``uid=fng-winenroll,cn=sysaccounts,cn=etc,$SUFFIX``.
   ``cn=config`` is not replicated and the ``ipaapi`` uid/gid differ between
   servers, so every server needs its own map. The map is returned to the
   updater as an update; the updater then runs the "reload ldapi mappings"
   task (``ldapupdate.run_ldapi_reload_task``) because an autobind entry was
   added or modified.

2. The initial realm keys: an EC P-384 escrow key (only in ``server`` escrow
   mode) and an EC P-256 enrollment token signing key, stored as
   ``cn=<kid>,cn=keys,cn=windows,cn=etc,$SUFFIX``. ``kid`` is the RFC 7638
   JWK thumbprint (SHA-256, base64url). Existing keys and key ids are never
   replaced. Two servers upgraded concurrently for the first time may both
   create a key of the same purpose; that is harmless because every key
   stays valid for verification and decryption, and the single-valued key
   id attributes converge by replication.

The plugin runs with Directory Manager rights on install, replica install and
upgrade (``plugin: update_fng_windows`` in 76-fng-windows.update).
"""

import json
import logging
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwcrypto import jwk

from ipalib import Registry, errors
from ipalib import Updater
from ipalib.constants import IPAAPI_USER, IPAAPI_GROUP
from ipapython.dn import DN

logger = logging.getLogger(__name__)

register = Registry()

WINENROLL_UID = 'fng-winenroll'
AUTOBIND_CN = 'fng-winenroll'

KEY_PURPOSE_ESCROW = 'escrow'
KEY_PURPOSE_ENROLL = 'enroll-signing'

ESCROW_MODE_SERVER = 'server'
ESCROW_MODE_OFFLINE = 'offline'

# purpose -> (curve class, JWK crv)
KEY_CURVES = {
    KEY_PURPOSE_ESCROW: (ec.SECP384R1, 'P-384'),
    KEY_PURPOSE_ENROLL: (ec.SECP256R1, 'P-256'),
}

# purpose -> attribute of cn=windows,cn=etc that selects the current key
KEY_ID_ATTRS = {
    KEY_PURPOSE_ESCROW: 'fngwinescrowkeyid',
    KEY_PURPOSE_ENROLL: 'fngwinenrollkeyid',
}

LDAP_GENERALIZED_TIME_FORMAT = '%Y%m%d%H%M%SZ'


def winenroll_dn(basedn):
    """DN of the Windows enrollment service identity"""
    return DN(('uid', WINENROLL_UID), ('cn', 'sysaccounts'), ('cn', 'etc'),
              basedn)


def autobind_dn():
    """DN of the per-server LDAPI autobind map of uid=fng-winenroll"""
    return DN(('cn', AUTOBIND_CN), ('cn', 'auto_bind'), ('cn', 'config'))


def build_autobind_update(basedn, uid, gid):
    """Return the ldapupdate update that maps uid/gid to fng-winenroll

    The update has the structure that LDAPUpdate.parse_update_file emits:
    ``default`` values create the entry, ``only`` values are enforced on an
    existing entry as well (the ipaapi uid/gid may change, for instance
    after a restore on a rebuilt machine). The logic mirrors
    ``Service.add_autobind_entry``.
    """
    if not isinstance(uid, int) or not isinstance(gid, int):
        raise TypeError('uid and gid must be integers')
    if uid <= 0 or gid <= 0:
        # Never map root (or the root group): uid 0 autobinds as Directory
        # Manager and must keep doing so.
        raise ValueError('refusing to map uid/gid %d/%d' % (uid, gid))

    def b(value):
        return str(value).encode('utf-8')

    return {
        'dn': autobind_dn(),
        'default': [
            {'attr': 'objectClass', 'value': b'top'},
            {'attr': 'objectClass', 'value': b'nsLDAPIFixedAuthMap'},
            {'attr': 'cn', 'value': b(AUTOBIND_CN)},
        ],
        'updates': [
            {'action': 'only', 'attr': 'uidNumber', 'value': b(uid)},
            {'action': 'only', 'attr': 'gidNumber', 'value': b(gid)},
            {'action': 'only', 'attr': 'nsslapd-authenticateAsDN',
             'value': b(winenroll_dn(basedn))},
        ],
    }


def canonical_json(obj):
    """Canonical JSON bytes (doc/ng/windows-design.md, section 7.1)"""
    return json.dumps(obj, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False).encode('utf-8')


def public_jwk_with_kid(public_key):
    """Return the public JWK (dict) of an EC public key, including ``kid``

    ``kid`` is the RFC 7638 thumbprint (SHA-256, base64url without padding)
    as computed by jwcrypto. Only the members kty, crv, x, y and kid are
    present.
    """
    key = jwk.JWK.from_pyca(public_key)
    public = key.export_public(as_dict=True)
    result = {name: public[name] for name in ('kty', 'crv', 'x', 'y')}
    result['kid'] = key.thumbprint()
    return result


def generate_key(purpose):
    """Generate a new key pair for ``purpose``

    :return: dict with ``kid`` (str), ``public_jwk`` (dict, including kid)
             and ``private_der`` (unencrypted PKCS#8 DER bytes)
    """
    try:
        curve, _crv = KEY_CURVES[purpose]
    except KeyError:
        raise ValueError('unknown key purpose %r' % purpose) from None
    private_key = ec.generate_private_key(curve())
    public = public_jwk_with_kid(private_key.public_key())
    private_der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return {
        'kid': public['kid'],
        'public_jwk': public,
        'private_der': private_der,
    }


def generalized_time(now=None):
    """GeneralizedTime string (UTC) for ``now`` (seconds since the epoch)"""
    if now is None:
        now = time.time()
    return time.strftime(LDAP_GENERALIZED_TIME_FORMAT, time.gmtime(now))


def _first(entry, attr):
    values = entry.get(attr) or []
    return values[0] if values else None


def select_key_id(entries):
    """Choose the key id among existing key entries of one purpose

    The newest key by fngWinKeyCreated wins; ties and keys without a
    creation time are ordered by cn, so the choice is deterministic on
    every server.
    """
    def sort_key(entry):
        created = _first(entry, 'fngwinkeycreated')
        if created is None:
            created = ''
        elif not isinstance(created, str):
            # ldap2 decodes GeneralizedTime to datetime
            created = created.strftime(LDAP_GENERALIZED_TIME_FORMAT)
        return (created, str(_first(entry, 'cn') or ''))

    if not entries:
        return None
    return str(_first(max(entries, key=sort_key), 'cn'))


def required_purposes(escrow_mode):
    """Key purposes the plugin creates when no key of the purpose exists"""
    mode = (escrow_mode or ESCROW_MODE_SERVER).strip().lower()
    if mode == ESCROW_MODE_SERVER:
        return (KEY_PURPOSE_ESCROW, KEY_PURPOSE_ENROLL)
    # offline escrow: the server never holds an escrow private key; the
    # public-only key is supplied by winconfig-mod --escrow-public-key
    return (KEY_PURPOSE_ENROLL,)


@register()
class update_fng_windows(Updater):
    """
    Create the LDAPI autobind map of the Windows enrollment service identity
    and the initial Windows integration keys.
    """

    def execute(self, **options):
        ldap = self.api.Backend.ldap2
        basedn = self.api.env.basedn

        self._ensure_keys(ldap, basedn)

        updates = []
        try:
            uid = IPAAPI_USER.uid
            gid = IPAAPI_GROUP.gid
        except ValueError as e:
            logger.error("Cannot create the LDAPI autobind map for %s: %s",
                         WINENROLL_UID, e)
        else:
            updates.append(build_autobind_update(basedn, uid, gid))

        return False, updates

    def _find_keys(self, ldap, keys_dn):
        try:
            entries = ldap.get_entries(
                keys_dn, ldap.SCOPE_ONELEVEL, '(objectclass=fngwinkey)',
                ['cn', 'fngwinkeypurpose', 'fngwinkeycreated'])
        except errors.NotFound:
            entries = []
        return entries

    def _add_key(self, ldap, keys_dn, purpose):
        key = generate_key(purpose)
        kid = key['kid']
        entry = ldap.make_entry(
            DN(('cn', kid), keys_dn),
            objectclass=['top', 'fngWinKey'],
            cn=[kid],
            fngwinkeypurpose=[purpose],
            fngwinkeypublic=[canonical_json(key['public_jwk']).decode('utf-8')],
            fngwinkeyprivate=[key['private_der']],
            fngwinkeycreated=[generalized_time()],
            description=['Initial {} key created by update_fng_windows on {}'
                         .format(purpose, self.api.env.host)],
        )
        # only identifiers are ever logged, never key material
        ldap.add_entry(entry)
        logger.info("Created Windows %s key %s", purpose, kid)
        return kid

    def _ensure_keys(self, ldap, basedn):
        config_dn = DN(self.api.env.container_windows, basedn)
        keys_dn = DN(self.api.env.container_winkeys, basedn)
        try:
            config = ldap.get_entry(
                config_dn,
                ['fngwinescrowmode'] + sorted(KEY_ID_ATTRS.values()))
        except errors.NotFound:
            logger.error("Windows configuration %s not found, not creating "
                         "the Windows integration keys", config_dn)
            return

        purposes = required_purposes(_first(config, 'fngwinescrowmode'))
        existing = self._find_keys(ldap, keys_dn)

        changed = False
        for purpose in (KEY_PURPOSE_ESCROW, KEY_PURPOSE_ENROLL):
            entries = [
                e for e in existing
                if (_first(e, 'fngwinkeypurpose') or '').lower() == purpose
            ]
            kid_attr = KEY_ID_ATTRS[purpose]
            current = _first(config, kid_attr)
            if current:
                # A selected key id is never replaced. kid values are
                # base64url and therefore compared case-sensitively.
                if current not in {str(_first(e, 'cn')) for e in entries}:
                    logger.warning(
                        "Windows %s key id %s does not name an existing key; "
                        "not changing it", purpose, current)
                continue

            if entries:
                kid = select_key_id(entries)
            elif purpose in purposes:
                try:
                    kid = self._add_key(ldap, keys_dn, purpose)
                except errors.ExecutionError as e:
                    logger.error("Failed to create the Windows %s key: %s",
                                 purpose, e)
                    continue
            else:
                continue

            config[kid_attr] = [kid]
            changed = True
            logger.info("Selected Windows %s key %s", purpose, kid)

        if changed:
            try:
                ldap.update_entry(config)
            except errors.EmptyModlist:
                pass
