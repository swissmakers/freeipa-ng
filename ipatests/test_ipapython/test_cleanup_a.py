#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Regression tests for the py2/compat cleanup of ipapython and ipaplatform.

The tests pin the Python 3 behaviour that was kept when the six shims,
PY2 branches and old library fallbacks were removed.
"""

import abc
import importlib
import inspect
import os
import textwrap
import traceback
import warnings

import dns.resolver
import pytest

from ipapython import config as ipaconfig
from ipapython import dn as ipadn
from ipapython import dnsutil
from ipapython import ipaldap
from ipapython import ipautil
from ipapython import ssh
from ipapython.dn import AVA, DN
from ipapython.install import core, util
from ipapython.ipachangeconf import IPAChangeConf
from ipapython.kerberos import Principal

pytestmark = pytest.mark.tier0

SSH_B64 = (
    'AAAAB3NzaC1yc2EAAAADAQABAAABAQDGAX3xAeLeaJggwTqMjxNwa6XHBUAikXPGMzEpVrlL'
    'DCZtv00djsFTBi38PkgxBJVkgRWMrcBsr/35lq7P6w8KGIwA8GI48Z0qBS2NBMJ2u9WQ2hjL'
    'N6GdMlo77O0uJY3251p12pCVIS/bHRSq8kHO2No8g7KA9fGGcagPfQH+ee3t7HUkpbQkFTmb'
    'PPN++r3V8oVUk5LxbryB3UIIVzNmcSIn3JrXynlvui4MixvrtX6zx+O/bBo68o8/eZD26Qra'
    'hVbA09fivrn/4h3TM019Eu/c2jOdckfU3cHUV/3Tno5d6JicibyaoDDK7S/yjdn5jhaz8MSE'
    'ayQvFkZkiF0L'
)


class TestCIDict:
    def test_iterators(self):
        d = ipautil.CIDict(Foo=1, bar=2)
        valueiterator = type(iter({}.values()))
        assert type(iter(d)) is valueiterator
        assert type(d.keys()) is valueiterator
        assert type(d.iterkeys()) is valueiterator
        assert inspect.isgenerator(d.items())
        assert inspect.isgenerator(d.values())
        assert inspect.isgenerator(d.iteritems())
        assert inspect.isgenerator(d.itervalues())
        assert sorted(d) == ['Foo', 'bar']
        assert sorted(d.keys()) == ['Foo', 'bar']
        assert sorted(d.items()) == [('Foo', 1), ('bar', 2)]
        assert sorted(d.values()) == [1, 2]
        assert d.copy() == d
        assert sorted(d.copy().keys()) == ['Foo', 'bar']

    def test_no_has_key(self):
        d = ipautil.CIDict(Foo=1)
        assert not hasattr(d, 'has_key')
        assert 'FOO' in d


def test_fsdecode():
    assert ipautil.fsdecode is os.fsdecode


def test_run_text_io():
    result = ipautil.run(['/bin/cat'], stdin='abcé',
                         capture_output=True, encoding='utf-8')
    assert result.output == 'abcé'
    assert result.raw_output == 'abcé'.encode('utf-8')

    result = ipautil.run(['/bin/sh', '-c', 'echo err >&2'],
                         capture_error=True)
    assert result.error_output == 'err\n'
    assert result.output is None


class TestDN:
    def test_val_encode_decode(self):
        assert ipadn.val_encode('a') == 'a'
        assert ipadn.val_decode('a') == 'a'
        with pytest.raises(TypeError):
            ipadn.val_encode(b'a')

    def test_ava_input(self):
        assert AVA('cn', 1).value == '1'
        assert type(AVA('cn', 'x').value) is str
        with pytest.raises(TypeError):
            AVA('cn', b'x')
        assert str(DN(('cn', 'a'), 'dc=example,dc=test')) == \
            'cn=a,dc=example,dc=test'

    def test_dn_ctypes(self):
        dn_ctypes = pytest.importorskip('ipapython.dn_ctypes')
        for value in ('cn=a+uid=b,dc=x', b'cn=a+uid=b,dc=x'):
            result = dn_ctypes.str2dn(value)
            assert [[(a, v) for a, v, _f in rdn] for rdn in result] == [
                [('cn', 'a'), ('uid', 'b')], [('dc', 'x')]]
            assert all(type(a) is str and type(v) is str
                       for rdn in result for a, v, _f in rdn)
        assert dn_ctypes.str2dn(None) == []
        assert dn_ctypes.str2dn('') == []


class TestDNSUtil:
    @pytest.fixture(name='res')
    def resolver(self):
        return dnsutil.DNSResolver(configure=False)

    def test_resolve_methods(self, res):
        assert res.resolve.__func__ is dns.resolver.Resolver.resolve
        assert (res.resolve_address.__func__ is
                dns.resolver.Resolver.resolve_address)

    def test_resolve_address(self, res):
        calls = []

        def fake_resolve(qname, *args, **kwargs):
            calls.append((qname.to_text(), args, kwargs))
            return 'answer'

        res.resolve = fake_resolve
        assert res.resolve_address('192.0.2.1', lifetime=3) == 'answer'
        assert len(calls) == 1
        qname, args, kwargs = calls[0]
        assert qname == '1.2.0.192.in-addr.arpa.'
        assert args == ()
        assert kwargs['rdtype'] == dns.rdatatype.PTR
        assert kwargs['lifetime'] == 3

    def test_nameservers(self, res):
        res.nameservers = ['192.0.2.1 port 5353', '192.0.2.2']
        assert res.nameservers == ['192.0.2.1', '192.0.2.2']
        assert res.nameserver_ports == {'192.0.2.1': 5353}
        with pytest.raises(ValueError):
            res.nameservers = ['not an address']

    def test_dnsname(self):
        name = dnsutil.DNSName('example.test.')
        assert bool(dnsutil.DNSName('@'))
        assert name.ToASCII() == 'example.test.'
        assert type(name.ToASCII()) is str
        assert str(name) == 'example.test.'
        assert dnsutil.DNSName('é.test.').ToASCII() == 'xn--9ca.test.'
        assert str(dnsutil.DNSName('é.test.')) == 'é.test.'


def test_principal_ordering():
    a = Principal('a@EXAMPLE.TEST')
    b = Principal('host/b.example.test@EXAMPLE.TEST')
    assert a < b
    assert not b < a
    assert str(b) == 'host/b.example.test@EXAMPLE.TEST'
    assert type(str(b)) is str


def test_ssh_public_key_types():
    openssh = 'ssh-rsa %s' % SSH_B64
    assert ssh.SSHPublicKey(openssh).openssh() == openssh
    assert ssh.SSHPublicKey(SSH_B64).openssh() == openssh
    with pytest.raises(TypeError):
        ssh.SSHPublicKey(1)


def test_ipachangeconf_dump_line():
    conf = IPAChangeConf('test')
    assert conf._dump_line('a', 1, ' ', DN('cn=x')) == 'a1 cn=x'


class TestLDAPClient:
    @pytest.fixture(name='client')
    def ldapclient(self):
        return ipaldap.LDAPClient(None, no_schema=True)

    def test_attribute_type(self, client):
        assert client.get_attribute_type('cn') is str
        for attr in ('nsds5replicalastupdatestart',
                     'nsds5replicalastupdateend',
                     'nsds5replicalastinitstart',
                     'nsds5replicalastinitend'):
            assert client.get_attribute_type(attr) is str
        assert client.get_attribute_single_value('cn') is None

    def test_encode_decode(self, client):
        assert client.encode('abc') == b'abc'
        assert client.encode(DN('cn=a')) == b'cn=a'
        assert client.encode(['a', 1]) == [b'a', b'1']
        assert client.decode(b'abc', 'cn') == 'abc'
        assert client.decode(b'20200101000000Z',
                             'nsds5replicalastupdatestart') == \
            '20200101000000Z'

    def test_filter_escape_bytes(self):
        flt = ipaldap.LDAPClient.make_filter_from_attr('x', b'\x00\xff')
        assert flt == '(x=\\00\\ff)'

    def test_entry_attr_alias(self):
        class AttributeType:
            names = ('cn', 'commonName')

        class Schema:
            def get_obj(self, cls, name):
                if name.lower() in ('cn', 'commonname'):
                    return AttributeType()
                return None

        class Client(ipaldap.LDAPClient):
            schema = Schema()

        entry = ipaldap.LDAPEntry(Client(None, no_schema=True), DN('cn=x'))
        entry['cn'] = ['x']
        assert entry['commonName'] == ['x']
        assert entry['CN'] == ['x']


class TestInstallFramework:
    def test_yield_from_reraise(self):
        def sub():
            yield 1
            raise ValueError('boom')

        def gen():
            yield util.from_(sub())

        with pytest.raises(ValueError, match='boom') as e:
            list(util.run_generator_with_yield_from(gen()))
        frames = [f.name for f in traceback.extract_tb(e.value.__traceback__)]
        assert 'sub' in frames

    def test_configurable_reraise(self):
        class Boom(core.Configurable):
            def _configure(self):
                raise RuntimeError('boom')
                yield  # pylint: disable=unreachable

        boom = Boom()
        with pytest.raises(RuntimeError, match='boom') as e:
            boom.validate()
        assert boom.done()
        frames = [f.name for f in traceback.extract_tb(e.value.__traceback__)]
        assert '_configure' in frames

    def test_property_binding(self):
        class Conf(core.Configurable):
            answer = core.Property(42)

            def _configure(self):
                yield

        assert Conf().answer == 42
        assert Conf(answer=1).answer == 1
        assert Conf.answer.__outer_class__ is Conf
        assert Conf.answer.__outer_name__ == 'answer'
        assert Conf.answer.__name__ == 'Conf.answer'


def test_parse_config(tmp_path, monkeypatch):
    conf = tmp_path / 'default.conf'
    conf.write_text(textwrap.dedent("""\
        [global]
        realm = EXAMPLE.TEST
        domain = example.test
        xmlrpc_uri = https://ipa.example.test/ipa/xml
        """))

    class Paths:
        IPA_DEFAULT_CONF = str(conf)

    monkeypatch.setattr(ipaconfig, 'paths', Paths())
    monkeypatch.setattr(ipaconfig, 'config', ipaconfig.IPAConfig())
    parse_config = getattr(ipaconfig, '__parse_config')
    parse_config(discover_server=True)
    assert ipaconfig.config.default_realm == 'EXAMPLE.TEST'
    assert ipaconfig.config.default_domain == 'example.test'
    assert ipaconfig.config.default_server == ['ipa.example.test']


class TestPlatform:
    def test_authconfig_metaclass(self):
        authconfig = importlib.import_module('ipaplatform.redhat.authconfig')
        base = authconfig.RedHatAuthToolBase
        assert isinstance(base, abc.ABCMeta)
        assert base.__qualname__ == 'RedHatAuthToolBase'
        with pytest.raises(TypeError):
            base()  # pylint: disable=abstract-class-instantiated
        assert isinstance(authconfig.get_auth_tool(), base)

    @pytest.mark.parametrize('name', ['fedora', 'nixos'])
    def test_platform_init_no_warning(self, name):
        mod = importlib.import_module('ipaplatform.' + name)
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            importlib.reload(mod)
        assert mod.NAME == name

    @pytest.mark.parametrize('name', [
        'debian', 'fedora', 'nixos', 'opencloudos', 'redhat', 'rhel',
        'tencentos'])
    def test_platform_constants(self, name):
        mod = importlib.import_module('ipaplatform.%s.constants' % name)
        assert mod.constants is not None
        assert {'constants', 'User', 'Group'} <= set(mod.__all__)
