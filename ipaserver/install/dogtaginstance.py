# Authors: Ade Lee <alee@redhat.com>
#
# Copyright (C) 2014  Red Hat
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
#

"""CA and KRA installer helpers kept at their 4.x import path.

freeipa-ng has no Dogtag instance any more (the CA is ``ipaserver.ca``,
installed by ``cainstance`` and ``krainstance``). This module keeps the
names other code imports from here:

* ``PKIIniLoader.verify_pki_config_override()``: ansible-freeipa
  (``ipaserver_test``) and the ``--pki-config-override`` knob validate
  the override file with it on every run;
* :func:`get_security_domain` and :func:`is_installing_replica`
  (``ipa-kra-install``);
* :data:`INTERNAL_TOKEN`.

``--pki-config-override`` keeps the pkispawn INI syntax of 4.x. The native
installer maps a documented subset of it (``ipaca_customize.ini``: the
``ipa_*`` key variables and the ``pki_*`` key, algorithm and OCSP
settings) to native settings; immutable 4.x settings and settings the
native CA has no equivalent for are rejected, so an override file never
silently stops having an effect.
"""

import configparser
import io
import logging
import os

from ipalib import api, errors
from ipaplatform.paths import paths
from ipapython import ipautil
from ipapython.dn import DN
from ipaserver.ca.client import DogtagClient
from ipaserver.masters import SERVICE_LIST


logger = logging.getLogger(__name__)


INTERNAL_TOKEN = "internal"


def get_security_domain():
    """
    Get the security domain (``DomainInfo`` dict) from the REST interface
    of the CA on ``api.env.ca_host``.

    The call is unauthenticated and goes through httpd on port 443, which
    serves ``/ca/rest`` and ``/ca/v2`` from Dogtag and native CA servers
    alike.
    """
    with ipautil.log_level_override():
        with DogtagClient(api.env.ca_host, port=443,
                          ca_bundle=paths.IPA_CA_CRT,
                          client_cert=False) as client:
            return client.get_security_domain_info()


def is_installing_replica(sys_type):
    """Return True when another server already provides *sys_type*.

    We expect one subsystem of each type per deployment: once a server
    provides it (``cn=<sys_type>,cn=<fqdn>,cn=masters`` in any state,
    hidden ng servers included), a new installation is a replica. The
    entry of this host itself does not count.

    :param sys_type: ``CA`` or ``KRA``
    """
    if sys_type not in SERVICE_LIST:
        raise ValueError("Unknown service '{}'.".format(sys_type))
    conn = api.Backend.ldap2
    base_dn = DN(api.env.container_masters, api.env.basedn)
    try:
        entries = conn.get_entries(
            base_dn, conn.SCOPE_SUBTREE,
            conn.make_filter({'objectClass': 'ipaConfigObject',
                              'cn': sys_type}, rules=conn.MATCH_ALL),
            ['cn'])
    except errors.NotFound:
        return False
    own = api.env.host.lower()
    for entry in entries:
        if len(entry.dn) != len(base_dn) + 2:
            continue
        if entry.dn[1].value.lower() != own:
            return True
    return False


# ---------------------------------------------------------------------------
# --pki-config-override
# ---------------------------------------------------------------------------

#: the customizable settings of 4.x (``ipaca_customize.ini``); the override
#: file is read on top of them, so ``ipa_*`` variables keep their effect
#: on the ``pki_*`` settings that use them
_CUSTOMIZE_TEMPLATE = """\
[DEFAULT]
ipa_key_algorithm=SHA256withRSA
ipa_key_size=2048
ipa_key_type=rsa
ipa_signing_algorithm=SHA256withRSA
ipa_ca_key_algorithm=%(ipa_key_algorithm)s
ipa_ca_key_size=3072
ipa_ca_key_type=%(ipa_key_type)s
ipa_ca_signing_algorithm=%(ipa_signing_algorithm)s
pki_admin_password=
pki_backup_keys=True
pki_backup_password=%(pki_admin_password)s
pki_audit_signing_key_algorithm=%(ipa_key_algorithm)s
pki_audit_signing_key_size=%(ipa_key_size)s
pki_audit_signing_key_type=%(ipa_key_type)s
pki_audit_signing_signing_algorithm=%(ipa_signing_algorithm)s
pki_subsystem_key_algorithm=%(ipa_key_algorithm)s
pki_subsystem_key_size=%(ipa_key_size)s
pki_subsystem_key_type=%(ipa_key_type)s
pki_subsystem_signing_algorithm=%(ipa_signing_algorithm)s
pki_default_ocsp_uri=
pki_random_serial_numbers_enable=True

[CA]
pki_ca_signing_key_algorithm=%(ipa_ca_key_algorithm)s
pki_ca_signing_key_size=%(ipa_ca_key_size)s
pki_ca_signing_key_type=%(ipa_ca_key_type)s
pki_ca_signing_signing_algorithm=%(ipa_ca_signing_algorithm)s
pki_ocsp_signing_key_algorithm=%(ipa_key_algorithm)s
pki_ocsp_signing_key_size=%(ipa_key_size)s
pki_ocsp_signing_key_type=%(ipa_key_type)s
pki_ocsp_signing_signing_algorithm=%(ipa_signing_algorithm)s

[KRA]
pki_kra_ephemeral_requests=True
pki_storage_key_algorithm=%(ipa_key_algorithm)s
pki_storage_key_size=%(ipa_key_size)s
pki_storage_key_type=%(ipa_key_type)s
pki_storage_signing_algorithm=%(ipa_signing_algorithm)s
pki_transport_key_algorithm=%(ipa_key_algorithm)s
pki_transport_key_size=%(ipa_key_size)s
pki_transport_key_type=%(ipa_key_type)s
pki_transport_signing_algorithm=%(ipa_signing_algorithm)s
"""

_KEY_PREFIXES = ('ca_signing', 'ocsp_signing', 'audit_signing', 'subsystem',
                 'storage', 'transport')
_KEY_FIELDS = ('key_algorithm', 'key_size', 'key_type', 'signing_algorithm')

#: settings mapped to native settings
_SUPPORTED_KEYS = frozenset(
    ['ipa_key_algorithm', 'ipa_key_size', 'ipa_key_type',
     'ipa_signing_algorithm', 'ipa_ca_key_algorithm', 'ipa_ca_key_size',
     'ipa_ca_key_type', 'ipa_ca_signing_algorithm',
     'pki_default_ocsp_uri', 'pki_random_serial_numbers_enable',
     'pki_enable_random_serial_numbers', 'pki_backup_keys',
     'pki_backup_password', 'pki_kra_ephemeral_requests']
    + ['pki_%s_%s' % (prefix, field)
       for prefix in _KEY_PREFIXES for field in _KEY_FIELDS])

#: customizable 4.x settings without a native meaning: accepted (a copy of
#: ipaca_customize.ini stays valid) and logged
_ACCEPTED_KEYS = frozenset(
    ['pki_admin_email', 'pki_status_request_timeout', 'pki_san_inject',
     'pki_san_for_server_cert']
    + ['pki_sslserver_%s' % field for field in _KEY_FIELDS]
    + ['pki_%s_token' % prefix
       for prefix in _KEY_PREFIXES + ('sslserver',)])

#: settings 4.x never allowed to override (ipaca_default.ini and the
#: values its installer computed); the HSM settings come from the
#: --token-* options
_IMMUTABLE_KEYS = frozenset((
    'pki_admin_cert_file', 'pki_admin_cert_request_type',
    'pki_admin_dualkey', 'pki_admin_name', 'pki_admin_nickname',
    'pki_admin_password', 'pki_admin_subject_dn', 'pki_admin_uid',
    'pki_ajp_secret', 'pki_audit_group', 'pki_audit_signing_nickname',
    'pki_audit_signing_subject_dn', 'pki_ca_hostname', 'pki_ca_port',
    'pki_ca_signing_cert_path', 'pki_ca_signing_csr_path',
    'pki_ca_signing_nickname', 'pki_ca_signing_record_create',
    'pki_ca_signing_serial_number', 'pki_ca_signing_subject_dn',
    'pki_ca_starting_crl_number', 'pki_cert_chain_nickname',
    'pki_cert_chain_path', 'pki_client_admin_cert_p12',
    'pki_client_database_dir', 'pki_client_database_password',
    'pki_client_database_purge', 'pki_client_dir',
    'pki_client_pkcs12_password', 'pki_clone', 'pki_clone_pkcs12_password',
    'pki_clone_pkcs12_path', 'pki_clone_reindex_data',
    'pki_clone_replicate_schema', 'pki_clone_replication_clone_port',
    'pki_clone_replication_master_port', 'pki_clone_replication_security',
    'pki_clone_setup_replication', 'pki_clone_uri', 'pki_dns_domainname',
    'pki_ds_base_dn', 'pki_ds_bind_dn', 'pki_ds_create_new_db',
    'pki_ds_database', 'pki_ds_hostname', 'pki_ds_ldap_port',
    'pki_ds_ldaps_port', 'pki_ds_password', 'pki_ds_remove_data',
    'pki_ds_secure_connection', 'pki_ds_secure_connection_ca_nickname',
    'pki_ds_secure_connection_ca_pem_file', 'pki_enable_proxy',
    'pki_existing', 'pki_external', 'pki_external_pkcs12_password',
    'pki_external_pkcs12_path', 'pki_external_step_two', 'pki_group',
    'pki_hostname', 'pki_hsm_enable', 'pki_hsm_libfile',
    'pki_hsm_modulename', 'pki_import_admin_cert',
    'pki_instance_configuration_path', 'pki_instance_name',
    'pki_issuing_ca', 'pki_issuing_ca_hostname',
    'pki_issuing_ca_https_port', 'pki_issuing_ca_uri',
    'pki_master_crl_enable', 'pki_ocsp_signing_nickname',
    'pki_ocsp_signing_subject_dn', 'pki_pkcs12_password',
    'pki_pkcs12_path', 'pki_profiles_in_ldap',
    'pki_replica_number_range_end', 'pki_replica_number_range_start',
    'pki_replication_password', 'pki_request_number_range_end',
    'pki_request_number_range_start', 'pki_security_domain_hostname',
    'pki_security_domain_https_port', 'pki_security_domain_name',
    'pki_security_domain_password', 'pki_security_domain_user',
    'pki_self_signed_token', 'pki_serial_number_range_end',
    'pki_serial_number_range_start', 'pki_server_database_password',
    'pki_share_db', 'pki_share_dbuser_dn', 'pki_skip_configuration',
    'pki_skip_ds_verify', 'pki_skip_installation', 'pki_skip_sd_verify',
    'pki_sslserver_nickname', 'pki_sslserver_subject_dn', 'pki_standalone',
    'pki_storage_nickname', 'pki_storage_subject_dn', 'pki_subordinate',
    'pki_subordinate_create_new_security_domain', 'pki_subsystem',
    'pki_subsystem_nickname', 'pki_subsystem_subject_dn',
    'pki_subsystem_type', 'pki_token_name', 'pki_token_password',
    'pki_transport_nickname', 'pki_transport_subject_dn',
    'pki_use_oaep_rsa_keywrap', 'pki_user', 'pki_request_id_generator',
    'pki_cert_id_generator',
))

#: signing algorithm names the native CA signs with (JSS names)
SIGNING_ALGORITHMS = (
    'SHA256withRSA', 'SHA384withRSA', 'SHA512withRSA',
    'SHA256withRSA/PSS', 'SHA384withRSA/PSS', 'SHA512withRSA/PSS',
    'SHA256withEC', 'SHA384withEC', 'SHA512withEC',
)

#: pkispawn curve names -> curve names of ipaserver.ca.token
_CURVES = {
    'nistp256': 'P-256', 'nistp384': 'P-384', 'nistp521': 'P-521',
    'p-256': 'P-256', 'p-384': 'P-384', 'p-521': 'P-521',
    'secp256r1': 'P-256', 'secp384r1': 'P-384', 'secp521r1': 'P-521',
}

_RSA_SIZES = (2048, 3072, 4096, 7168, 8192)

#: native nickname of every key the override can size
CA_KEY_NICKNAMES = {
    'ocsp_signing': 'ocspSigningCert cert-pki-ca',
    'audit_signing': 'auditSigningCert cert-pki-ca',
    'subsystem': 'subsystemCert cert-pki-ca',
}
KRA_KEY_NICKNAMES = {
    'storage': 'storageCert cert-pki-kra',
    'transport': 'transportCert cert-pki-kra',
    'audit_signing': 'auditSigningCert cert-pki-kra',
}


class KeySpec:
    """A key type with its RSA size or EC curve."""

    __slots__ = ('key_type', 'key_size', 'curve')

    def __init__(self, key_type, key_size=None, curve=None):
        self.key_type = key_type
        self.key_size = key_size
        self.curve = curve

    def __eq__(self, other):
        if not isinstance(other, KeySpec):
            return NotImplemented
        return (self.key_type, self.key_size, self.curve) == \
            (other.key_type, other.key_size, other.curve)

    def __hash__(self):
        return hash((self.key_type, self.key_size, self.curve))

    def __repr__(self):
        if self.key_type == 'ec':
            return 'KeySpec(ec:%s)' % self.curve
        return 'KeySpec(%s:%s)' % (self.key_type, self.key_size)


def _parse_key(filename, what, key_type, key_size):
    key_type = (key_type or 'rsa').strip().lower()
    size = (key_size or '').strip()
    if key_type == 'rsa':
        try:
            bits = int(size)
        except ValueError:
            raise ValueError(
                "'{}': {} key size {!r} is not a number".format(
                    filename, what, size))
        if bits not in _RSA_SIZES:
            raise ValueError(
                "'{}': {} RSA key size {} is not one of {}".format(
                    filename, what, bits,
                    ', '.join(str(s) for s in _RSA_SIZES)))
        return KeySpec('rsa', key_size=bits)
    if key_type in ('ecc', 'ec'):
        curve = _CURVES.get(size.lower())
        if curve is None:
            raise ValueError(
                "'{}': {} EC curve {!r} is not one of nistp256, nistp384, "
                "nistp521".format(filename, what, size))
        return KeySpec('ec', curve=curve)
    raise ValueError(
        "'{}': {} key type {!r} is not supported by the IPA CA (rsa, "
        "ecc)".format(filename, what, key_type))


def _parse_algorithm(filename, what, value):
    value = (value or '').strip()
    for name in SIGNING_ALGORITHMS:
        if name.lower() == value.lower():
            return name
    raise ValueError(
        "'{}': {} {!r} is not one of {}".format(
            filename, what, value, ', '.join(SIGNING_ALGORITHMS)))


def _parse_bool(filename, key, value):
    try:
        return configparser.RawConfigParser.BOOLEAN_STATES[
            value.strip().lower()]
    except KeyError:
        raise ValueError(
            "'{}': {} must be a boolean, not {!r}".format(
                filename, key, value))


class PKIConfigOverride:
    """Native settings resolved from a ``--pki-config-override`` file.

    :ivar ca_key: :class:`KeySpec` of the CA signing key
    :ivar ca_cert_signing_algorithm: algorithm signing the CA certificate
        itself (self-signed CA, CSR of an external CA)
    :ivar ca_signing_algorithm: ``[ca] signing_algorithm`` (certificates
        the CA issues)
    :ivar ca_keys: ``{nickname: KeySpec}`` of the OCSP, subsystem and CA
        audit keys
    :ivar kra_keys: ``{nickname: KeySpec}`` of the KRA keys
    :ivar default_ocsp_uri: ``[ca] default_ocsp_uri`` or ``''``
    :ivar backup_keys: write ``/root/cacert.p12``
    :ivar backup_password: password of the key backup (``''``: the
        Directory Manager password)
    :ivar overridden: names of the attributes the file changed
    """

    ATTRIBUTES = ('ca_key', 'ca_cert_signing_algorithm',
                  'ca_signing_algorithm', 'ca_keys', 'kra_keys',
                  'default_ocsp_uri', 'backup_keys', 'backup_password')

    def __init__(self, **values):
        for name in self.ATTRIBUTES:
            setattr(self, name, values[name])
        self.overridden = frozenset(values.get('overridden', ()))

    def is_overridden(self, name):
        return name in self.overridden


class PKIIniLoader:
    """``--pki-config-override`` support (4.x pkispawn INI syntax)."""

    # supported subsystems
    subsystems = ('CA', 'KRA')

    @classmethod
    def _read_user_file(cls, filename):
        """Return the raw ``(section, key)`` pairs set by *filename*."""
        if not os.path.isabs(filename):
            raise ValueError(
                "Config file '{}' is not an absolute path.".format(filename)
            )
        if not os.path.isfile(filename):
            raise ValueError(
                "Config file '{}' does not exist.".format(filename)
            )
        try:
            with open(filename) as f:
                text = f.read()
            raw = configparser.RawConfigParser()
            raw.optionxform = str
            raw.read_string(text, source=filename)
        except (OSError, UnicodeDecodeError, configparser.Error) as e:
            raise ValueError(
                "Invalid config '{}': {}".format(filename, e)
            )
        pairs = []
        for key in raw.defaults():
            pairs.append((raw.default_section, key))
        for section in raw.sections():
            for key in raw.options(section):
                if key not in raw.defaults() or \
                        raw.get(section, key, raw=True) != \
                        raw.defaults()[key]:
                    pairs.append((section, key))
        return text, raw.sections(), pairs

    @classmethod
    def verify_pki_config_override(cls, filename):
        """Verify a pki config override file.

        * *filename* must be an absolute path to an existing file
        * the file must be a valid INI file with the sections ``DEFAULT``,
          ``CA`` and ``KRA`` only
        * it must not set immutable or unsupported settings
        * the values must be valid for the native CA

        :param filename: path to pki.ini
        :raises ValueError: when the file is not acceptable
        """
        cls.load_pki_config_override(filename)

    @classmethod
    def load_pki_config_override(cls, filename=None):
        """Resolve *filename* (or only the defaults when None).

        :returns: :class:`PKIConfigOverride`
        :raises ValueError: when the file is not acceptable
        """
        defaults = cls._resolve(None, None)
        if filename is None:
            return PKIConfigOverride(**defaults)
        text, sections, pairs = cls._read_user_file(filename)
        unknown_sections = [s for s in sections if s not in cls.subsystems]
        if unknown_sections:
            raise ValueError(
                "'{}' has unsupported sections: {}".format(
                    filename, ', '.join(sorted(unknown_sections))))
        keys = {key for _section, key in pairs}
        immutable = sorted(k for k in keys if k in _IMMUTABLE_KEYS)
        if immutable:
            raise ValueError(
                "'{}' overrides immutable options: {}".format(
                    filename, ', '.join(immutable)
                )
            )
        unsupported = sorted(k for k in keys
                             if k not in _SUPPORTED_KEYS
                             and k not in _ACCEPTED_KEYS)
        if unsupported:
            raise ValueError(
                "'{}' sets options the IPA CA does not support: {}".format(
                    filename, ', '.join(unsupported)))
        for key in sorted(keys & _ACCEPTED_KEYS):
            logger.info("%s: %s has no effect on the IPA CA", filename, key)
        values = cls._resolve(filename, text)
        values['overridden'] = [
            name for name in PKIConfigOverride.ATTRIBUTES
            if values[name] != defaults[name]]
        return PKIConfigOverride(**values)

    @classmethod
    def _resolve(cls, filename, text):
        cfg = configparser.ConfigParser(
            interpolation=configparser.BasicInterpolation())
        cfg.optionxform = str
        cfg.read_string(_CUSTOMIZE_TEMPLATE, source='<ipaca_customize>')
        if text is not None:
            try:
                user = configparser.RawConfigParser()
                user.optionxform = str
                user.read_string(text, source=filename)
                cfg.read_file(io.StringIO(text), source=filename)
            except configparser.Error as e:
                raise ValueError(
                    "Invalid config '{}': {}".format(filename, e))
            # a [DEFAULT] value must not be hidden by a section value of
            # the template (pki_ca_signing_* and the KRA keys live in the
            # subsystem sections)
            for section in cls.subsystems:
                for key, value in user.defaults().items():
                    if not user.has_section(section) or \
                            key not in user.options(section) or \
                            user.get(section, key, raw=True) == value:
                        cfg.set(section, key, value)
        name = filename or '<defaults>'

        def get(section, key):
            try:
                return cfg.get(section, key)
            except configparser.Error as e:
                raise ValueError(
                    "Invalid config '{}': {}".format(name, e))

        def key_spec(section, prefix):
            return _parse_key(
                name, 'pki_%s' % prefix,
                get(section, 'pki_%s_key_type' % prefix),
                get(section, 'pki_%s_key_size' % prefix))

        ca_key = key_spec('CA', 'ca_signing')
        ca_keys = {nickname: key_spec('CA', prefix)
                   for prefix, nickname in CA_KEY_NICKNAMES.items()}
        kra_keys = {nickname: key_spec('KRA', prefix)
                    for prefix, nickname in KRA_KEY_NICKNAMES.items()}
        for section, prefix in (('CA', 'ocsp_signing'),
                                ('CA', 'audit_signing'),
                                ('CA', 'subsystem'), ('KRA', 'storage'),
                                ('KRA', 'transport')):
            _parse_algorithm(name, 'pki_%s_key_algorithm' % prefix,
                             get(section, 'pki_%s_key_algorithm' % prefix))
            _parse_algorithm(name, 'pki_%s_signing_algorithm' % prefix,
                             get(section,
                                 'pki_%s_signing_algorithm' % prefix))
        cert_alg = _parse_algorithm(
            name, 'pki_ca_signing_key_algorithm',
            get('CA', 'pki_ca_signing_key_algorithm'))
        signing_alg = _parse_algorithm(
            name, 'pki_ca_signing_signing_algorithm',
            get('CA', 'pki_ca_signing_signing_algorithm'))
        if not _parse_bool(name, 'pki_kra_ephemeral_requests',
                           get('KRA', 'pki_kra_ephemeral_requests')):
            raise ValueError(
                "'{}': the IPA KRA always uses ephemeral requests "
                "(pki_kra_ephemeral_requests)".format(name))
        rsn_keys = ['pki_random_serial_numbers_enable']
        if cfg.has_option('CA', 'pki_enable_random_serial_numbers'):
            rsn_keys.append('pki_enable_random_serial_numbers')
        for key in rsn_keys:
            if not _parse_bool(name, key, get('CA', key)):
                raise ValueError(
                    "'{}': the IPA CA always issues random serial numbers "
                    "({})".format(name, key))
        ocsp_uri = get('CA', 'pki_default_ocsp_uri').strip()
        if ocsp_uri and not ocsp_uri.startswith(('http://', 'https://')):
            raise ValueError(
                "'{}': pki_default_ocsp_uri must be an http(s) URL".format(
                    name))
        return dict(
            ca_key=ca_key,
            ca_cert_signing_algorithm=cert_alg,
            ca_signing_algorithm=signing_alg,
            ca_keys=ca_keys,
            kra_keys=kra_keys,
            default_ocsp_uri=ocsp_uri,
            backup_keys=_parse_bool(name, 'pki_backup_keys',
                                    get('CA', 'pki_backup_keys')),
            backup_password=get('CA', 'pki_backup_password'),
        )
