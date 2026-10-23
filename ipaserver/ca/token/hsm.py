#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""HSM tokens configured by ``ipaCaHSMConfiguration``.

``doc/ng/ca-design.md`` 14.4. The value of ``ipaCaHSMConfiguration`` is
``<token name>;<library path>`` (``ipaserver/install/ca.py``); token
names with ``:`` or ``;`` are invalid. The PIN is the
``hardware-<token>`` entry of ``password.conf`` (Dogtag format). Keys on
an HSM are generated non-extractable (design 14.3). Owner: W1-token.
"""

import logging
import os

from ipaserver.ca import errors
from ipaserver.ca.token.nss import read_password_conf, token_pin
from ipaserver.ca.token.token import PKCS11Token

logger = logging.getLogger(__name__)

MAX_TOKEN_NAME = 32


def validate_token_name(token_name):
    """Return *token_name* if it is a usable HSM token label.

    :raises CAValueError: for empty names, ``internal``, names with
        ``:``/``;``/control characters or longer than 32 octets
    """
    if not isinstance(token_name, str) or not token_name.strip():
        raise errors.CAValueError("HSM token name must not be empty")
    if token_name != token_name.strip():
        raise errors.CAValueError("HSM token name has surrounding blanks")
    if ':' in token_name or ';' in token_name:
        raise errors.CAValueError("Colon and semi-colon are not allowed in "
                                  "a token name.")
    if any(ord(c) < 0x20 for c in token_name):
        raise errors.CAValueError("HSM token name has control characters")
    if len(token_name.encode('utf-8')) > MAX_TOKEN_NAME:
        raise errors.CAValueError("HSM token name longer than %d octets"
                                  % MAX_TOKEN_NAME)
    if token_name.lower() == 'internal':
        raise errors.CAValueError("'internal' is not an HSM token")
    return token_name


def parse_hsm_configuration(value):
    """Parse ``'<token>;<library path>'``.

    :returns: ``(token_name, library_path)``
    :raises CAValueError: for malformed values or names with ``:``/``;``
    """
    if isinstance(value, bytes):
        value = value.decode('utf-8', 'replace')
    if not isinstance(value, str) or value.count(';') != 1:
        raise errors.CAValueError("ipaCaHSMConfiguration must be "
                                  "'<token>;<library path>'")
    token_name, library = value.split(';')
    validate_token_name(token_name)
    if not library or not os.path.isabs(library) or '\x00' in library:
        raise errors.CAValueError("HSM library path must be absolute")
    return token_name, library


class HSMToken(PKCS11Token):
    """Token on an HSM PKCS#11 module.

    :param config: :class:`ipaserver.ca.config.CAConfig`
    :raises TokenError: when the module cannot be loaded, the token is
        missing or the PIN is wrong
    """

    def __init__(self, config, clock=None):
        token = config.token
        if not token.module:
            raise errors.ConfigError("[token] module is required for type "
                                     "pkcs11", section='token', key='module')
        token_name = validate_token_name(token.token_name)
        password_file = config.paths.password_file
        self.password_file = password_file

        def pin_provider():
            return token_pin(read_password_conf(password_file), token_name)

        super().__init__(
            token.module, token_name, pin_provider,
            session_pool_size=token.session_pool_size,
            generation_file=config.paths.token_generation_file,
            reload_check_interval=token.reload_check_interval,
            clock=clock)
