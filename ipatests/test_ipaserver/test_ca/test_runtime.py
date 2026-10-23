#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.runtime`."""

import os
import threading

import pytest

from ipaserver.ca import runtime as runtime_mod
from ipaserver.ca.errors import CAError


class FakeComponent:
    def __init__(self, name):
        self.name = name
        self.closed = 0

    def close(self):
        self.closed += 1


def make_runtime(ca_config, calls, fail=None):
    def factory(name):
        def build(*args):
            calls.append(name)
            if fail and fail.pop(name, False):
                raise RuntimeError('boom')
            return FakeComponent(name)
        return build

    builders = {name: factory(name) for name in runtime_mod.Runtime._BUILDERS}
    return runtime_mod.Runtime(
        ca_config, token_factory=factory('token'),
        pool_factory=factory('ldap_pool'), builders=builders)


def test_lazy_and_cached(ca_config):
    calls = []
    rt = make_runtime(ca_config, calls)
    assert calls == []
    first = rt.ca
    assert rt.ca is first
    assert calls == ['ca']
    assert rt.token.name == 'token'
    assert rt.ldap_pool.name == 'ldap_pool'
    assert rt.token_if_open() is rt.token


def test_failed_build_retried(ca_config):
    calls = []
    rt = make_runtime(ca_config, calls, fail={'crl': True})
    with pytest.raises(RuntimeError):
        rt.crl
    assert rt.crl.name == 'crl'
    assert calls == ['crl', 'crl']


def test_close(ca_config):
    calls = []
    rt = make_runtime(ca_config, calls)
    token, pool, audit = rt.token, rt.ldap_pool, rt.audit
    rt.close()
    rt.close()
    assert (token.closed, pool.closed, audit.closed) == (1, 1, 1)
    with pytest.raises(CAError):
        rt.ca


def test_concurrent_build_once(ca_config):
    calls = []
    rt = make_runtime(ca_config, calls)
    barrier = threading.Barrier(8)
    results = []

    def worker():
        barrier.wait()
        results.append(rt.kra)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert calls == ['kra']
    assert all(r is results[0] for r in results)


def test_unknown_builder_rejected(ca_config):
    with pytest.raises(CAError):
        runtime_mod.Runtime(ca_config, builders={'nope': lambda r: None})
    with pytest.raises(CAError):
        runtime_mod.Runtime(None)


def test_fork_detection(ca_config):
    calls = []
    rt = make_runtime(ca_config, calls)
    rt.token
    pid = os.fork()
    if pid == 0:  # child
        code = 1
        try:
            try:
                rt.token
            except CAError:
                code = 0
            # the child must not close the parent's resources
            rt.close()
        finally:
            os._exit(code)
    _, status = os.waitpid(pid, 0)
    assert os.WEXITSTATUS(status) == 0
    assert rt.token.closed == 0


def test_singleton(ca_config):
    calls = []
    rt = make_runtime(ca_config, calls)
    runtime_mod.set_runtime(rt)
    try:
        assert runtime_mod.get_runtime() is rt
    finally:
        runtime_mod.reset_runtime()
    assert rt._closed
    with pytest.raises(CAError):
        runtime_mod.set_runtime(object())


def test_get_runtime_loads_config(ca_config):
    runtime_mod.reset_runtime()
    try:
        rt = runtime_mod.get_runtime(ca_config.source_path)
        assert rt.config.general.host == 'ca1.ipa.test'
        assert runtime_mod.get_runtime() is rt
    finally:
        runtime_mod.reset_runtime()
