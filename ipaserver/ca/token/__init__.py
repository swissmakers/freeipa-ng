#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""PKCS#11 key tokens (NSS softoken, HSM, SoftToken for tests).

Keys never leave the token; callers get :class:`~.token.KeyHandle` and
:class:`~.token.Signer` objects (ADR-0001 4.3, ``doc/ng/ca-design.md``
section 14). Owner: W1-token.
"""

import logging

from ipaserver.ca import errors

logger = logging.getLogger(__name__)

__all__ = ['open_token', 'default_extractable']


def open_token(config, clock=None):
    """Open the token configured in ``[token]``.

    ``type = nss`` returns :class:`~.nss.NSSSoftToken` on
    ``[paths] token_dir``; ``type = pkcs11`` returns :class:`~.hsm.HSMToken`.
    Never returns a SoftToken.

    :raises TokenError: when the module cannot be loaded or the PIN is bad
    """
    kind = config.token.type
    if kind == 'nss':
        from ipaserver.ca.token.nss import NSSSoftToken
        return NSSSoftToken(config, clock=clock)
    if kind == 'pkcs11':
        from ipaserver.ca.token.hsm import HSMToken
        return HSMToken(config, clock=clock)
    raise errors.ConfigError("unsupported token type %r" % (kind,),
                             section='token', key='type')


def default_extractable(token):
    """Extractability rule of design 14.3 for keys generated on *token*.

    True on the NSS softoken (shared system and LWCA keys travel through
    Custodia), False on an HSM.
    """
    from ipaserver.ca.token.hsm import HSMToken
    return not isinstance(token, HSMToken)
