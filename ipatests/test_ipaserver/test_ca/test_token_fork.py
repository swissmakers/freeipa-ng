#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Fork safety of the PKCS#11 layer (design 5.1.1, 14.2).

A forked child must not use the parent's module, sessions or handles; it
initialises the library itself (``C_Initialize`` after ``fork()``,
PKCS#11 v2.40 6.7.7) and the parent keeps working afterwards.
"""

import json
import os

import pytest

from ipaserver.ca import errors
from ipaserver.ca.token import open_token
from ipaserver.ca.token.module import PKCS11Module
from ipaserver.ca.x509 import verify

from ipatests.test_ipaserver.test_ca.test_token_helpers import (
    make_nss_config, make_softhsm_config)

DATA = b'fork test'


def run_in_child(fn):
    """Run *fn* in a forked child; return its JSON-able result."""
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:  # child
        os.close(read_fd)
        try:
            payload = {'ok': True, 'result': fn()}
        except BaseException as e:
            payload = {'ok': False,
                       'error': '%s: %s' % (type(e).__name__, e)}
        try:
            os.write(write_fd, json.dumps(payload).encode('utf-8'))
        finally:
            os._exit(0)
    os.close(write_fd)
    chunks = []
    while True:
        chunk = os.read(read_fd, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(read_fd)
    _pid, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
    return json.loads(b''.join(chunks).decode('utf-8'))


@pytest.fixture(params=['nss', 'softhsm'])
def token_config(request, ca_config_factory, monkeypatch, ca_tmpdir):
    """Configuration of each real token type."""
    if request.param == 'nss':
        return make_nss_config(ca_config_factory)
    return make_softhsm_config(ca_config_factory, monkeypatch, ca_tmpdir)


def test_child_reinitialises(token_config):
    parent = open_token(token_config)
    try:
        key = parent.generate_key_pair('fork key', 'EC')
        parent.sign(key, 'SHA256withEC', DATA)

        def child():
            outcome = {}
            for name, call in (
                    ('sign', lambda: parent.sign(key, 'SHA256withEC', DATA)),
                    ('random', lambda: parent.random(8)),
                    ('lookup', lambda: parent.get_private_key('fork key')),
                    ('module', parent.module.initialize),
                    ('functions', parent.module.functions)):
                try:
                    call()
                    outcome[name] = 'no error'
                except errors.TokenNotReady:
                    outcome[name] = 'TokenNotReady'
            # closing the inherited token must not touch the parent
            parent.close()
            fresh = open_token(token_config)
            try:
                child_key = fresh.get_private_key('fork key')
                sig = fresh.sign(child_key, 'SHA256withEC', DATA)
                verify.verify_signature(child_key.public_key, sig, DATA,
                                        'SHA256withEC')
                outcome['child_sig'] = sig.hex()
                outcome['fresh_random'] = len(fresh.random(16))
            finally:
                fresh.close()
            return outcome

        result = run_in_child(child)
        assert result['ok'], result.get('error')
        outcome = result['result']
        for name in ('sign', 'random', 'lookup', 'module', 'functions'):
            assert outcome[name] == 'TokenNotReady', name
        assert outcome['fresh_random'] == 16
        verify.verify_signature(key.public_key,
                                bytes.fromhex(outcome['child_sig']), DATA,
                                'SHA256withEC')
        # the parent still works after the child initialised, used and
        # finalised the library
        sig = parent.sign(key, 'SHA256withEC', DATA)
        verify.verify_signature(key.public_key, sig, DATA, 'SHA256withEC')
        assert len(parent.random(4)) == 4
        assert parent.get_private_key('fork key').key_id == key.key_id
    finally:
        parent.close()


def test_child_of_child(token_config):
    """Two fork generations each initialise their own instance."""
    parent = open_token(token_config)
    try:
        parent.generate_key_pair('gen', 'RSA', 2048)

        def grandchild():
            tok = open_token(token_config)
            try:
                key = tok.get_private_key('gen')
                return tok.sign(key, 'SHA256withRSA', DATA).hex()
            finally:
                tok.close()

        def child():
            tok = open_token(token_config)
            try:
                mine = tok.sign(tok.get_private_key('gen'), 'SHA256withRSA',
                                DATA).hex()
                nested = run_in_child(grandchild)
                return [mine, nested, tok.random(2).hex() != '']
            finally:
                tok.close()

        result = run_in_child(child)
        assert result['ok'], result.get('error')
        mine, nested, alive = result['result']
        assert nested['ok'], nested.get('error')
        # PKCS#1 v1.5 is deterministic
        assert mine == nested['result']
        assert alive
        key = parent.get_private_key('gen')
        assert parent.sign(key, 'SHA256withRSA', DATA).hex() == mine
    finally:
        parent.close()


def test_module_object_bound_to_pid(token_config):
    parent = open_token(token_config)
    try:
        module = PKCS11Module(parent.module.path,
                              parent.module.init_parameters)

        def child():
            # a module created (not initialised) before the fork can be
            # initialised in the child; it then belongs to the child
            module.initialize()
            try:
                return [s.token_label for s in module.slots()]
            finally:
                module.finalize()
        result = run_in_child(child)
        assert result['ok'], result.get('error')
        assert parent.label in result['result']
        assert module.initialized_pid is None
    finally:
        parent.close()
