# Copyright (C) 2015 FreeIPa Project Contributors, see 'COPYING' for license.

import enum
import json
import logging
import os
import re
import stat
import time
from base64 import b64decode

from ipalib import api
from ipalib import x509
from ipaserver.secrets import pkcs12
from ipaserver.secrets.kem import IPAKEMKeys, KEMLdap
from ipaserver.secrets.client import CustodiaClient
from ipaplatform.paths import paths
from ipaplatform.constants import constants
from ipaserver.install.service import SimpleServiceInstance
from ipapython import ipautil
from ipapython import ipaldap
from ipapython.certdb import NSSDatabase
from ipaserver.install import sysupgrade

logger = logging.getLogger(__name__)

#: shared keys of a CA replica (``keys/ca/<nickname>``)
CA_KEY_NICKNAMES = (
    'caSigningCert cert-pki-ca',
    'ocspSigningCert cert-pki-ca',
    'auditSigningCert cert-pki-ca',
    'subsystemCert cert-pki-ca',
)
#: shared keys of a KRA replica; the KRA uses the prefix ``ca`` as well
KRA_KEY_NICKNAMES = (
    'auditSigningCert cert-pki-kra',
    'storageCert cert-pki-kra',
    'subsystemCert cert-pki-ca',
    'transportCert cert-pki-kra',
)

#: members of a ``keys/ca/<nickname>`` payload (``doc/ng/ca-design.md`` 9.8)
KEY_EXPORT_PASSWORD = 'export password'
KEY_PKCS12_DATA = 'pkcs12 data'
#: upper bound of one Custodia key payload
MAX_KEY_PAYLOAD = 16 * 1024 * 1024
_NICKNAME_RE = re.compile(r'^[^\x00-\x1f\x7f/]{1,255}$')


class CustodiaModes(enum.Enum):
    # peer must have a CA
    CA_PEER = 'Custodia CA peer'
    # peer must have a CA, KRA preferred
    KRA_PEER = 'Custodia KRA peer'
    # any master will do
    MASTER_PEER = 'Custodia master peer'
    # local instance (first master)
    FIRST_MASTER = 'Custodia on first master'


def get_custodia_instance(config, mode):
    """Create Custodia instance

    :param config: configuration/installer object
    :param mode: CustodiaModes member
    :return: CustodiaInstance object

    The config object must have the following attribute

    *host_name*
      FQDN of the new replica/master
    *realm_name*
      Kerberos realm
    *master_host_name* (for *CustodiaModes.MASTER_PEER*)
      hostname of a master (may not have a CA)
    *ca_host_name* (for *CustodiaModes.CA_PEER*)
      hostname of a master with CA
    *kra_host_name* (for *CustodiaModes.KRA_PEER*)
      hostname of a master with KRA or CA

    For replicas, the instance will upload new keys and retrieve secrets
    to the same host. Therefore it uses *ca_host_name* instead of
    *master_host_name* to create a replica with CA.
    """
    assert isinstance(mode, CustodiaModes)
    logger.debug(
        "Custodia client for '%r' with promotion %s.",
        mode, 'yes' if mode != CustodiaModes.FIRST_MASTER else 'no'
    )
    if mode == CustodiaModes.CA_PEER:
        # In case we install replica with CA, prefer CA host as source for
        # all Custodia secret material.
        custodia_peer = config.ca_host_name
    elif mode == CustodiaModes.KRA_PEER:
        custodia_peer = config.kra_host_name
    elif mode == CustodiaModes.MASTER_PEER:
        custodia_peer = config.master_host_name
    elif mode == CustodiaModes.FIRST_MASTER:
        custodia_peer = None
    else:
        raise RuntimeError("Unknown custodia mode %s" % mode)

    if custodia_peer is None:
        # use ldapi with local dirsrv instance
        logger.debug("Custodia uses LDAPI.")
    else:
        logger.info("Custodia uses '%s' as master peer.", custodia_peer)

    return CustodiaInstance(
        host_name=config.host_name,
        realm=config.realm_name,
        custodia_peer=custodia_peer
    )


def parse_key_payload(nickname, value):
    """Validate a ``keys/ca/<nickname>`` reply.

    Dogtag masters (``ipaserver/secrets/handlers/nsscert.py`` of 4.x) and
    ng masters (``ipaserver.ca.custodia``) both send the JSON object
    ``{"export password": <str>, "pkcs12 data": <base64 PKCS#12>}``.

    :param value: JSON text (str or bytes) or the decoded dict
    :returns: ``{'export password': str, 'pkcs12 data': base64 str}``
    :raises RuntimeError: when the payload is malformed
    """
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode('utf-8', 'replace')
    if isinstance(value, str):
        if len(value) > MAX_KEY_PAYLOAD:
            raise RuntimeError(
                "Custodia payload of '{}' is too large".format(nickname))
        try:
            value = json.loads(value)
        except ValueError:
            raise RuntimeError(
                "Custodia payload of '{}' is not JSON".format(nickname))
    if not isinstance(value, dict):
        raise RuntimeError(
            "Custodia payload of '{}' is not a JSON object".format(nickname))
    password = value.get(KEY_EXPORT_PASSWORD)
    data = value.get(KEY_PKCS12_DATA)
    if not isinstance(password, str) or not password:
        raise RuntimeError(
            "Custodia payload of '{}' has no export password".format(
                nickname))
    if not isinstance(data, str) or not data:
        raise RuntimeError(
            "Custodia payload of '{}' has no PKCS#12 data".format(nickname))
    try:
        decoded = b64decode(''.join(data.split()), validate=True)
    except ValueError:
        raise RuntimeError(
            "PKCS#12 data of '{}' is not base64".format(nickname))
    if not decoded:
        raise RuntimeError(
            "Custodia payload of '{}' has no PKCS#12 data".format(nickname))
    return {KEY_EXPORT_PASSWORD: password, KEY_PKCS12_DATA: data}


def _check_nickname(nickname):
    if not isinstance(nickname, str) or not _NICKNAME_RE.match(nickname):
        raise ValueError("Invalid key nickname {!r}".format(nickname))
    return nickname


def _write_secret(path, data):
    if isinstance(data, str):
        data = data.encode('utf-8')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)


class CustodiaInstance(SimpleServiceInstance):
    def __init__(self, host_name=None, realm=None, custodia_peer=None):
        super(CustodiaInstance, self).__init__("ipa-custodia")
        self.config_file = paths.IPA_CUSTODIA_CONF
        self.server_keys = paths.IPA_CUSTODIA_KEYS
        self.custodia_peer = custodia_peer
        self.fqdn = host_name
        self.realm = realm
        if realm is not None:
            self.suffix = ipautil.realm_to_suffix(realm)
        self._client = None

    @property
    def ldap_uri(self):
        if self.custodia_peer is None:
            return ipaldap.realm_to_ldapi_uri(self.realm)
        else:
            return "ldap://{}".format(self.custodia_peer)

    def __config_file(self):
        template_file = os.path.basename(self.config_file) + '.template'
        template = os.path.join(paths.USR_SHARE_IPA_DIR, template_file)
        sub_dict = dict(
            IPA_CUSTODIA_CONF_DIR=paths.IPA_CUSTODIA_CONF_DIR,
            IPA_CUSTODIA_KEYS=paths.IPA_CUSTODIA_KEYS,
            IPA_CUSTODIA_SOCKET=paths.IPA_CUSTODIA_SOCKET,
            IPA_CUSTODIA_AUDIT_LOG=paths.IPA_CUSTODIA_AUDIT_LOG,
            LDAP_URI=ipaldap.realm_to_ldapi_uri(self.realm),
            UID=constants.HTTPD_USER.uid,
            GID=constants.HTTPD_USER.pgid
        )
        conf = ipautil.template_file(template, sub_dict)
        with open(self.config_file, "w") as f:
            f.write(conf)
            ipautil.flush_sync(f)

    def create_instance(self):
        if self.ldap_uri.startswith('ldapi://'):
            # local case, ensure container exists
            self.step("Making sure custodia container exists",
                      self.__create_container)

        self.step("Generating ipa-custodia config file", self.__config_file)
        self.step("Generating ipa-custodia keys", self.__gen_keys)
        super(CustodiaInstance, self).create_instance(
            gensvc_name='KEYS',
            fqdn=self.fqdn,
            ldap_suffix=ipautil.realm_to_suffix(self.realm),
            realm=self.realm
        )
        sysupgrade.set_upgrade_state('custodia', 'installed', True)

    def uninstall(self):
        super(CustodiaInstance, self).uninstall()
        keystore = IPAKEMKeys({
            'server_keys': self.server_keys,
            'ldap_uri': self.ldap_uri
        })
        keystore.remove_server_keys_file()
        ipautil.remove_file(self.config_file)
        ipautil.remove_file(paths.IPA_CUSTODIA_SOCKET)
        sysupgrade.set_upgrade_state('custodia', 'installed', False)

    def __gen_keys(self):
        keystore = IPAKEMKeys({
            'server_keys': self.server_keys,
            'ldap_uri': self.ldap_uri
        })
        keystore.generate_server_keys()

    def upgrade_instance(self):
        installed = sysupgrade.get_upgrade_state("custodia", "installed")
        if installed:
            if (not os.path.isfile(self.server_keys)
                    or not os.path.isfile(self.config_file)):
                logger.warning(
                    "Custodia server keys or config are missing, forcing "
                    "reinstallation of ipa-custodia."
                )
                installed = False

        if not installed:
            logger.info("Custodia service is being configured")
            self.create_instance()
        else:
            old_config = open(self.config_file).read()
            self.__config_file()
            new_config = open(self.config_file).read()
            if new_config != old_config:
                logger.info("Restarting Custodia")
                self.restart()

        mode = os.stat(self.server_keys).st_mode
        if stat.S_IMODE(mode) != 0o600:
            logger.info("Secure server.keys mode")
            os.chmod(self.server_keys, 0o600)

    def __create_container(self):
        """
        Runs the custodia update file to ensure custodia container is present.
        """
        self._ldap_update(['73-custodia.update'])

    def import_ra_key(self):
        cli = self._get_custodia_client()
        # please note that ipaCert part has to stay here for historical
        # reasons (old servers expect you to ask for ra/ipaCert during
        # replication as they store the RA agent cert in an NSS database
        # with this nickname)
        cli.fetch_key('ra/ipaCert')

    def import_dm_password(self):
        cli = self._get_custodia_client()
        cli.fetch_key('dm/DMHash')

    def _wait_keys(self):
        timeout = api.env.replication_wait_timeout
        deadline = int(time.time()) + timeout
        logger.debug("Waiting up to %s seconds to see our keys "
                     "appear on host %s", timeout, self.ldap_uri)

        konn = KEMLdap(self.ldap_uri)
        saved_e = None
        while True:
            try:
                return konn.check_host_keys(self.fqdn)
            except Exception as e:
                # Print message to console only once for first error.
                if saved_e is None:
                    print(
                        "  Waiting for keys to appear on host: {}, please "
                        "wait until this has completed.".format(
                            self.ldap_uri)
                    )
                # log only once for the same error
                if not isinstance(e, type(saved_e)):
                    logger.debug(
                        "Transient error getting keys: '%s'", e)
                    saved_e = e
                if int(time.time()) > deadline:
                    raise RuntimeError("Timed out trying to obtain keys.")
                time.sleep(1)

    def _get_custodia_client(self):
        if self.custodia_peer is None:
            raise ValueError("Can't replicate secrets without Custodia peer")
        if self._client is None:
            # Before we attempt to fetch keys from this host, make sure our
            # public keys have been replicated there.
            self._wait_keys()

            self._client = CustodiaClient(
                client_service='host@{}'.format(self.fqdn),
                keyfile=self.server_keys, keytab=paths.KRB5_KEYTAB,
                server=self.custodia_peer, realm=self.realm
            )
        return self._client

    def _fetch_payload(self, prefix, nickname):
        cli = self._get_custodia_client()
        value = cli.fetch_key('{}/{}'.format(prefix, nickname), False)
        return parse_key_payload(nickname, value)

    def fetch_ca_key(self, nickname):
        """Fetch the shared CA or KRA key *nickname* from the Custodia peer.

        Requests ``keys/ca/<nickname>``: 4.13.4 Dogtag masters
        (``ipa-custodia-pki-tomcat``) and ng masters
        (``ipa-custodia-ipa-ca``) answer it with the same payload, which
        ``ipaserver.ca.install.install_replica_keys()`` imports. Waits until
        the KEM public keys of this host are visible on the peer, like the
        other key transfers.

        :returns: ``{'export password': str, 'pkcs12 data': base64 str}``
        :raises RuntimeError: malformed payload
        :raises requests.HTTPError: the peer refused or does not have the key
        """
        return self._fetch_payload('ca', _check_nickname(nickname))

    def _get_keys(self, cacerts_file, cacerts_pwd, data):
        # Fetch all needed keys one by one, re-protect them with
        # cacerts_pwd in a temporary NSS database and combine them in a
        # single PKCS#12 file (FreeIPA 4.x used Dogtag's PKCS12Export).
        prefix = data['prefix']
        certlist = [_check_nickname(n) for n in data['list']]

        with NSSDatabase(None) as tmpdb:
            tmpdb.create_db()
            crtpwfile = os.path.join(tmpdb.secdir, 'crtpwfile')
            _write_secret(crtpwfile, cacerts_pwd)

            for index, nickname in enumerate(certlist):
                payload = self._fetch_payload(prefix, nickname)
                pk12pwfile = os.path.join(tmpdb.secdir,
                                          'pk12pwfile-%d' % index)
                _write_secret(pk12pwfile, payload[KEY_EXPORT_PASSWORD])
                pk12file = os.path.join(tmpdb.secdir, 'pk12file-%d' % index)
                _write_secret(pk12file, b64decode(payload[KEY_PKCS12_DATA]))
                tmpdb.run_pk12util([
                    '-k', tmpdb.pwd_file,
                    '-n', nickname,
                    '-i', pk12file,
                    '-w', pk12pwfile
                ])

            # Add CA certificates
            self.export_ca_certs_nssdb(tmpdb, True)

            blobs = []
            for index, nickname in enumerate(certlist):
                exported = os.path.join(tmpdb.secdir, 'export-%d.p12' % index)
                # certificates unencrypted, so that the merge can drop the
                # CA certificates every export repeats
                tmpdb.run_pk12util([
                    '-o', exported,
                    '-n', nickname,
                    '-k', tmpdb.pwd_file,
                    '-w', crtpwfile,
                    '-C', 'NONE'
                ])
                with open(exported, 'rb') as f:
                    blobs.append(f.read())

            extra_certs = []
            for nickname, _trust_flags in tmpdb.list_certs():
                if nickname in certlist:
                    continue
                cert = tmpdb.get_cert(nickname)
                extra_certs.append(
                    (nickname, cert.public_bytes(x509.Encoding.DER)))

            bundle = pkcs12.merge_pkcs12(blobs, cacerts_pwd, extra_certs)
        pkcs12.write_pkcs12_file(cacerts_file, bundle)

    def get_ca_keys(self, cacerts_file, cacerts_pwd):
        data = {'prefix': 'ca',
                'list': CA_KEY_NICKNAMES}
        self._get_keys(cacerts_file, cacerts_pwd, data)

    def get_kra_keys(self, cacerts_file, cacerts_pwd):
        data = {'prefix': 'ca',
                'list': KRA_KEY_NICKNAMES}
        self._get_keys(cacerts_file, cacerts_pwd, data)
