#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Client-side decryption of escrow envelopes for the offline escrow mode
(winlaps-show / winbitlocker-show --private-key-file).

The private key never reaches the server: the commands request the JWE
envelopes and decrypt them locally (ECDH-ES on P-384 with A256GCM).
"""

import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwcrypto import jwe, jwk
from jwcrypto.common import JWException

from ipaclient.frontend import CommandOverride
from ipalib import errors
from ipalib.parameters import Str
from ipalib.plugable import Registry
from ipalib.text import _

register = Registry()

_ALGS = ['ECDH-ES', 'A256GCM']


def load_private_key(path):
    try:
        with open(path, 'rb') as f:
            data = f.read(65536)
    except OSError as e:
        raise errors.ValidationError(name='private_key_file', error=str(e))
    try:
        if data.lstrip().startswith(b'{'):
            key = jwk.JWK.from_json(data.decode('utf-8'))
        else:
            pkey = serialization.load_pem_private_key(data, password=None)
            if not isinstance(pkey, ec.EllipticCurvePrivateKey):
                raise ValueError('not an EC key')
            key = jwk.JWK.from_pyca(pkey)
    except (ValueError, TypeError, JWException) as e:
        raise errors.ValidationError(
            name='private_key_file',
            error=_('not an unencrypted EC P-384 private key (%s)') % e)
    if key.get('crv') != 'P-384' or not key.has_private:
        raise errors.ValidationError(
            name='private_key_file',
            error=_('the escrow key must be an EC P-384 private key'))
    return key


def decrypt(key, envelope):
    """Return ``(fng_context, plaintext)`` of an escrow envelope."""
    token = jwe.JWE()
    token.allowed_algs = _ALGS
    try:
        token.deserialize(envelope, key=key)
        plaintext = json.loads(token.payload.decode('utf-8'))
    except (JWException, ValueError, TypeError, UnicodeDecodeError):
        raise errors.ValidationError(
            name='private_key_file',
            error=_('an envelope does not decrypt with this key'))
    fng = token.jose_header.get('fng') or {}
    return fng, plaintext


class _EscrowOverride(CommandOverride):
    takes_options = (
        Str('private_key_file?',
            cli_name='private_key_file',
            doc=_('Offline escrow private key (PEM PKCS#8 or JWK); '
                  'envelopes are decrypted locally'),
            cli_metavar='FILE',
            include='cli',
        ),
    )

    def forward(self, *args, **options):
        path = options.pop('private_key_file', None)
        if path is None:
            return super(_EscrowOverride, self).forward(*args, **options)
        key = load_private_key(path)
        options['envelope'] = True
        result = super(_EscrowOverride, self).forward(*args, **options)
        self.decrypt_result(key, result['result'])
        return result


@register(override=True, no_fail=True)
class winlaps_show(_EscrowOverride):
    def decrypt_result(self, key, result):
        for item in [result] + list(result.get('history') or []):
            envelope = item.pop('envelope', None)
            if not envelope:
                continue
            fng, plain = decrypt(key, envelope)
            if (fng.get('typ') != 'laps' or plain.get('acct') !=
                    fng.get('acct') or fng.get('seq') != item.get('seq')):
                raise errors.ValidationError(
                    name='envelope',
                    error=_('envelope context does not match'))
            item['password'] = plain.get('password')


@register(override=True, no_fail=True)
class winbitlocker_show(_EscrowOverride):
    def decrypt_result(self, key, result):
        for item in result.get('keys') or []:
            envelope = item.pop('envelope', None)
            if not envelope:
                continue
            fng, plain = decrypt(key, envelope)
            if (fng.get('typ') != 'bitlocker' or plain.get('pid') !=
                    fng.get('pid') or fng.get('pid') !=
                    item.get('protector_id')):
                raise errors.ValidationError(
                    name='envelope',
                    error=_('envelope context does not match'))
            item['recovery_password'] = plain.get('recovery_password')
