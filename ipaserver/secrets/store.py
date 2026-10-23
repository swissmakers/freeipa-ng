# Copyright (C) 2015  IPA Project Contributors, see COPYING for license

"""Key store of the IPA Custodia server (``/ipa/keys``).

Every key name ``keys/<store>/<name>[/<arg>]`` is mapped to a handler
script below ``paths.IPA_CUSTODIA_HANDLER`` that exports (or imports) the
key material as JSON. The CA stores ``ca`` and ``ca_wrapped`` are served by
the native CA (``ipaserver.ca.custodia.handler_main``) in the payload
formats of Dogtag (``doc/ng/ca-design.md`` 9.8), so 4.x Dogtag replicas,
Dogtag's LWCA key retrieval and ng replicas use the same requests.
"""

import os
import sys

from ipaserver.custodia.plugin import CSStore, CSStoreUnsupported

from ipaplatform.paths import paths
from ipapython import ipautil
from ipaserver.ca import constants as ca_constants


class UnknownKeyName(Exception):
    pass


class InvalidKeyArguments(Exception):
    pass


class DBMAPHandler:
    dbtype = None
    supports_extra_args = False

    def __init__(self, config, dbmap, nickname):
        dbtype = dbmap.get('type')
        if dbtype is None or dbtype != self.dbtype:
            raise ValueError(
                "Invalid type '{}', expected '{}'".format(
                    dbtype, self.dbtype
                )
            )
        self.config = config
        self.dbmap = dbmap
        self.nickname = nickname

    def export_key(self):
        raise CSStoreUnsupported(
            "{} cannot export keys".format(type(self).__name__))

    def import_key(self, value):
        raise CSStoreUnsupported(
            "{} cannot import keys".format(type(self).__name__))


class DBMAPCommandHandler(DBMAPHandler):
    def __init__(self, config, dbmap, nickname):
        super().__init__(config, dbmap, nickname)
        self.runas = dbmap.get('runas')
        self.command = os.path.join(
            paths.IPA_CUSTODIA_HANDLER,
            dbmap['command']
        )

    def run_handler(self, extra_args=(), stdin=None):
        """Run handler script to export / import key material
        """
        args = [self.command]
        args.extend(extra_args)
        kwargs = dict(
            runas=self.runas,
            encoding='utf-8',
        )

        if stdin:
            args.extend(['--import', '-'])
            kwargs.update(stdin=stdin)
        else:
            args.extend(['--export', '-'])
            kwargs.update(capture_output=True)

        result = ipautil.run(args, **kwargs)

        if stdin is None:
            return result.output
        else:
            return None


def log_error(error):
    print(error, file=sys.stderr)


class NSSWrappedCertDB(DBMAPCommandHandler):
    """
    Store that extracts private keys from the CA token, wrapped with the
    private key of the primary CA (Dogtag ``PKIArchiveOptions`` format).
    """
    dbtype = 'NSSDB'
    supports_extra_args = True

    OID_DES_EDE3_CBC = '1.2.840.113549.3.7'

    def __init__(self, config, dbmap, nickname, *extra_args):
        super().__init__(config, dbmap, nickname)

        # Extra args is either a single OID specifying desired wrap
        # algorithm, or empty.  If empty, we must assume that the
        # client is an old version that only supports DES-EDE3-CBC.
        #
        # Using either the client's requested algorithm or the
        # default of DES-EDE3-CBC, we pass it along to the handler
        # via the --algorithm option.
        #
        if len(extra_args) > 1:
            raise InvalidKeyArguments("Too many arguments")
        if len(extra_args) == 1:
            self.alg = extra_args[0]
        else:
            self.alg = self.OID_DES_EDE3_CBC

    def export_key(self):
        return self.run_handler([
            '--nickname', self.nickname,
            '--algorithm', self.alg,
        ])


class NSSCertDB(DBMAPCommandHandler):
    dbtype = 'NSSDB'

    def export_key(self):
        return self.run_handler(['--nickname', self.nickname])

    def import_key(self, value):
        return self.run_handler(
            ['--nickname', self.nickname],
            stdin=value
        )


# Exfiltrate the DM password Hash so it can be set in replica's and this
# way let a replica be install without knowing the DM password and yet
# still keep the DM password synchronized across replicas
class DMLDAP(DBMAPCommandHandler):
    dbtype = 'DMLDAP'

    def __init__(self, config, dbmap, nickname):
        super().__init__(config, dbmap, nickname)
        if nickname != 'DMHash':
            raise UnknownKeyName("Unknown Key Named '%s'" % nickname)

    def export_key(self):
        return self.run_handler()

    def import_key(self, value):
        self.run_handler(stdin=value)


class PEMFileHandler(DBMAPCommandHandler):
    dbtype = 'PEM'

    def export_key(self):
        return self.run_handler()

    def import_key(self, value):
        return self.run_handler(stdin=value)


# ``ca`` and ``ca_wrapped`` are always the handlers of the native CA
# (integration decision D-INT-12): freeipa-ng ships no handler for the
# Dogtag NSS database. A server that still has to be converted from Dogtag
# answers these requests once ipa-server-upgrade has converted it.
NAME_DB_MAP = {
    'ca': {
        'type': 'NSSDB',
        'handler': NSSCertDB,
        'command': 'ipa-custodia-ipa-ca',
        'runas': ca_constants.IPA_CA_UNIX_USER,
    },
    'ca_wrapped': {
        'type': 'NSSDB',
        'handler': NSSWrappedCertDB,
        'command': 'ipa-custodia-ipa-ca-wrapped',
        'runas': ca_constants.IPA_CA_UNIX_USER,
    },
    'ra': {
        'type': 'PEM',
        'handler': PEMFileHandler,
        'command': 'ipa-custodia-ra-agent',
        'runas': None,  # import needs root permission to write to directory
    },
    'dm': {
        'type': 'DMLDAP',
        'handler': DMLDAP,
        'command': 'ipa-custodia-dmldap',
        'runas': None,  # root
    }
}


def get_dbmap(name):
    """Return the handler map of the key store *name*.

    :raises UnknownKeyName:
    """
    try:
        return NAME_DB_MAP[name]
    except KeyError:
        raise UnknownKeyName("Unknown DB named '%s'" % name)


class IPASecStore(CSStore):

    def __init__(self, config=None):
        self.config = config

    def _get_handler(self, key):
        path = key.split('/', 3)
        if len(path) < 3 or path[0] != 'keys':
            raise ValueError('Invalid name')
        dbmap = get_dbmap(path[1])
        handler = dbmap['handler']
        if len(path) > 3 and not handler.supports_extra_args:
            raise InvalidKeyArguments('Handler does not support extra args')
        return handler(self.config, dbmap, path[2], *path[3:])

    def get(self, key):
        try:
            key_handler = self._get_handler(key)
            value = key_handler.export_key()
        except Exception as e:  # pylint: disable=broad-except
            log_error('Error retrieving key "%s": %s' % (key, str(e)))
            value = None
        return value

    def set(self, key, value, replace=False):
        try:
            key_handler = self._get_handler(key)
            key_handler.import_key(value)
        except Exception as e:  # pylint: disable=broad-except
            log_error('Error storing key "%s": %s' % (key, str(e)))


# backwards compatibility with FreeIPA 4.3 and 4.4.
iSecStore = IPASecStore
