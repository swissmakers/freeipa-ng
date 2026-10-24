#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.config`."""

import datetime
import ipaddress
import os

import pytest

from ipapython.dn import DN

from ipaserver.ca import config
from ipaserver.ca.errors import ConfigError


def test_defaults(ca_config):
    cfg = ca_config
    assert cfg.general.realm == 'IPA.TEST'
    assert cfg.general.domain == 'ipa.test'
    assert cfg.general.host == 'ca1.ipa.test'
    assert cfg.general.basedn == DN('dc=ipa,dc=test')
    assert cfg.general.subject_base == DN('O=IPA.TEST')
    assert cfg.timezone is datetime.timezone.utc
    assert cfg.ca.signing_algorithm == 'SHA256withRSA'
    assert cfg.ca.cert_status_update_interval == 600
    assert cfg.crl.update_interval == 240 * 60
    assert cfg.crl.daily_updates == ((1, 0),)
    assert cfg.ocsp.max_request_size == 5000
    assert cfg.ocsp.responder_id == 'by_key'
    assert cfg.acme.max_jws_size == 65536
    assert cfg.acme.certificate_retention == 30 * 86400
    assert cfg.kra.transport_padding == ('oaep', 'pkcs1v15')
    assert cfg.kra.max_data_size == 2 * 1048576
    assert cfg.web.max_body_kra == 4 * 1048576
    assert cfg.pruning.schedule is None
    assert cfg.audit.signing_nickname == 'auditSigningCert cert-pki-ca'
    assert ipaddress.ip_address('127.0.0.1') in \
        cfg.acme.validation_deny_networks[1]
    # revision 2 options (design section 6)
    assert cfg.general.timezone_check == 'enforce'
    assert cfg.ca.revoke_ca_endpoint is True
    assert cfg.crl.takeover_quiet_period == 86400
    assert cfg.ocsp.max_concurrent == 16
    assert cfg.ocsp.queue_timeout == 2
    assert cfg.acme.max_nonces == 100000
    assert cfg.acme.dogtag_compatible_keys == 'auto'
    assert cfg.acme.dns01_nameservers == ()
    assert cfg.acme.validation_deny_self is False
    assert cfg.acme.max_concurrent_validations == 4
    assert cfg.worker.orphan_key_grace == 600
    assert cfg.kra.ephemeral_requests is True


def test_kra_ephemeral_requests_true_only(ca_config_factory):
    # kra.ephemeralRequests: only true is implemented (no KRA request
    # records); translated Dogtag settings with true keep loading
    cfg = ca_config_factory({'kra': {'ephemeral_requests': 'yes'}})
    assert cfg.kra.ephemeral_requests is True
    with pytest.raises(ConfigError) as e:
        ca_config_factory({'kra': {'ephemeral_requests': 'false'}})
    assert 'only true is supported' in str(e.value)


def test_validation_deny_self(ca_config_factory):
    cfg = ca_config_factory({'acme': {'validation_deny_self': 'true'}})
    assert cfg.acme.validation_deny_self is True
    with pytest.raises(ConfigError):
        ca_config_factory({'acme': {'validation_deny_self': 'maybe'}})


def test_dns01_nameservers(ca_config_factory, ca_tmpdir):
    cfg = ca_config_factory({'acme': {
        'dns01_nameservers': '10.89.150.10, fd00::53'}})
    assert cfg.acme.dns01_nameservers == (
        ipaddress.ip_address('10.89.150.10'),
        ipaddress.ip_address('fd00::53'))
    text = config.render_config(cfg.as_dict())
    path = os.path.join(ca_tmpdir, 'ns.conf')
    with open(path, 'w') as f:
        f.write(text)
    again = config.load_config(path, default_conf=None)
    assert again.acme.dns01_nameservers == cfg.acme.dns01_nameservers


def test_derived_urls(ca_config):
    assert ca_config.ocsp_url == 'http://ipa-ca.ipa.test/ca/ocsp'
    assert ca_config.crl_url == \
        'http://ipa-ca.ipa.test/ipa/crl/MasterCRL.bin'
    assert ca_config.acme_base_url == 'https://ca1.ipa.test/acme'
    assert ca_config.ldap_uri == 'ldapi://%2Frun%2Fslapd-IPA-TEST.socket'


def test_ldapi_uri_from_realm(ca_config_factory):
    cfg = ca_config_factory({'global': {'ldap_uri': ''}})
    assert cfg.ldap_uri == 'ldapi://%2Frun%2Fslapd-IPA-TEST.socket'


def test_overrides_in_file(ca_config_factory):
    cfg = ca_config_factory({
        'crl': {'daily_updates': '1:00, 13:30', 'update_interval': '0'},
        'ocsp': {'reject_algorithms': 'SHA-1, MD5'},
        'pruning': {'enabled': 'yes', 'schedule': '0 2 * * 0,6'},
        'acme': {'base_url': 'https://ipa-ca.ipa.test/acme/'},
    })
    assert cfg.crl.daily_updates == ((1, 0), (13, 30))
    assert cfg.crl.update_interval == 0
    assert cfg.ocsp.reject_algorithms == ('SHA-1', 'MD5')
    assert cfg.pruning.enabled is True
    assert cfg.pruning.schedule == ((0,), (2,), None, None, (0, 6))
    assert cfg.acme_base_url == 'https://ipa-ca.ipa.test/acme'


def test_read_only(ca_config):
    with pytest.raises(AttributeError):
        ca_config.general = None
    with pytest.raises(AttributeError):
        ca_config.ca.signing_algorithm = 'x'
    with pytest.raises(AttributeError):
        getattr(ca_config.ca, 'no_such_option')
    with pytest.raises(AttributeError):
        getattr(ca_config, 'no_such_section')
    with pytest.raises(ConfigError):
        ca_config.section('nope')
    assert ca_config.section('global') is ca_config.general


def test_unknown_key_rejected(ca_config_factory):
    with pytest.raises(ConfigError) as e:
        ca_config_factory(text='\n[ca]\nsigning_algoritm = x\n')
    assert 'signing_algoritm' in str(e.value)


def test_unknown_section_rejected(ca_config_factory):
    with pytest.raises(ConfigError):
        ca_config_factory(text='\n[nonsense]\na = b\n')


@pytest.mark.parametrize('section,key,value', [
    ('global', 'ldap_pool_size', '0'),
    ('global', 'ldap_pool_size', 'many'),
    ('global', 'dogtag_timezone', 'Mars/Olympus'),
    ('global', 'host', 'bad host'),
    ('ca', 'search_time_limit', '-1'),
    ('crl', 'daily_updates', '25:00'),
    ('crl', 'link_extension', 'exe'),
    ('ocsp', 'max_request_size', '5 GB'),
    ('acme', 'validation_deny_networks', '10.0.0.0/33'),
    ('acme', 'http01_redirect_ports', '80,70000'),
    ('kra', 'transport_padding', 'oaep,oaep'),
    ('pruning', 'schedule', '* * *'),
    ('pruning', 'schedule', '61 * * * *'),
    ('token', 'token_name', 'a:b'),
    ('paths', 'token_dir', 'relative/path'),
    ('audit', 'enabled', 'maybe'),
    ('global', 'timezone_check', 'sometimes'),
    ('ocsp', 'max_concurrent', '0'),
    ('acme', 'max_nonces', '10'),
    ('acme', 'dogtag_compatible_keys', 'maybe'),
    ('acme', 'dns01_nameservers', 'ns1.ipa.test'),
    ('acme', 'max_concurrent_validations', '0'),
    ('acme', 'max_concurrent_validations', '65'),
    ('worker', 'orphan_key_grace', '5'),
    ('kra', 'ephemeral_requests', 'false'),
    ('kra', 'ephemeral_requests', 'maybe'),
])
def test_invalid_values(ca_config_factory, section, key, value):
    with pytest.raises(ConfigError) as e:
        ca_config_factory({section: {key: value}})
    assert e.value.section == section
    assert e.value.key == key


def test_pkcs11_requires_module(ca_config_factory):
    with pytest.raises(ConfigError):
        ca_config_factory({'token': {'type': 'pkcs11'}})
    cfg = ca_config_factory({'token': {
        'type': 'pkcs11', 'module': '/usr/lib64/pkcs11/libsofthsm2.so',
        'token_name': 'ipa'}})
    assert cfg.token.type == 'pkcs11'


def test_lowercase_realm_rejected(ca_config_factory):
    with pytest.raises(ConfigError):
        ca_config_factory({'global': {'realm': 'ipa.test'}})


def test_default_conf_fallback(ca_tmpdir):
    default_conf = os.path.join(ca_tmpdir, 'default.conf')
    with open(default_conf, 'w') as f:
        f.write('[global]\nrealm = IPA.TEST\ndomain = ipa.test\n'
                'host = ca2.ipa.test\nbasedn = dc=ipa,dc=test\n'
                'xmlrpc_uri = https://x/ipa/xml\n')
    cfg = config.load_config(None, default_conf=default_conf)
    assert cfg.general.host == 'ca2.ipa.test'
    assert cfg.source_path is None
    assert cfg.paths.token_dir == '/var/lib/ipa/ca/alias'


def test_missing_required(ca_tmpdir):
    with pytest.raises(ConfigError) as e:
        config.load_config(None, default_conf=None)
    assert e.value.section == 'global'


def test_missing_file(ca_tmpdir):
    path = os.path.join(ca_tmpdir, 'nope.conf')
    with pytest.raises(ConfigError):
        config.load_config(path, default_conf=None)
    cfg = config.load_config(path, default_conf=None, require_file=False,
                             overrides={'global': {
                                 'realm': 'IPA.TEST', 'domain': 'ipa.test',
                                 'host': 'ca1.ipa.test',
                                 'basedn': 'dc=ipa,dc=test'}})
    assert cfg.general.realm == 'IPA.TEST'


def test_render_round_trip(ca_config, ca_tmpdir):
    text = config.render_config(ca_config.as_dict())
    path = os.path.join(ca_tmpdir, 'rendered.conf')
    with open(path, 'w') as f:
        f.write(text)
    again = config.load_config(path, default_conf=None)
    assert again.as_dict() == ca_config.as_dict()


def test_render_rejects_unknown_and_multiline():
    with pytest.raises(ConfigError):
        config.render_config({'ca': {'nope': '1'}})
    with pytest.raises(ConfigError):
        config.render_config({'global': {'realm': 'A\nB'}})


@pytest.mark.parametrize('text,seconds', [
    ('0', 0), ('15', 15), ('15s', 15), ('30m', 1800), ('4h', 14400),
    ('30d', 2592000), (' 2 D ', 172800), (7, 7),
])
def test_parse_duration(text, seconds):
    assert config.parse_duration(text) == seconds


@pytest.mark.parametrize('text', ['', '-1', '1w', '1.5h', True, -3])
def test_parse_duration_invalid(text):
    with pytest.raises(ValueError):
        config.parse_duration(text)


@pytest.mark.parametrize('text,size', [
    ('5000', 5000), ('64K', 65536), ('64kib', 65536), ('2M', 2097152),
    ('1MiB', 1048576),
])
def test_parse_size(text, size):
    assert config.parse_size(text) == size


def test_parse_bool():
    assert config.parse_bool('Yes') is True
    assert config.parse_bool('off') is False
    with pytest.raises(ValueError):
        config.parse_bool('2')


def test_parse_timezone(monkeypatch):
    assert config.parse_timezone('UTC') is datetime.timezone.utc
    zurich = config.parse_timezone('Europe/Zurich')
    winter = datetime.datetime(2026, 1, 1, 12, tzinfo=zurich)
    assert winter.utcoffset() == datetime.timedelta(hours=1)
    monkeypatch.setenv('TZ', 'Europe/Zurich')
    local = config.parse_timezone('local')
    assert datetime.datetime(2026, 7, 1, tzinfo=local).utcoffset() == \
        datetime.timedelta(hours=2)
    monkeypatch.setenv('TZ', 'Not/AZone')
    with pytest.raises(ValueError):
        config.parse_timezone('local')


def test_schema_complete():
    """Every section documented in the design exists."""
    assert set(config.SCHEMA) == {
        'global', 'paths', 'token', 'ca', 'crl', 'ocsp', 'acme', 'kra',
        'worker', 'pruning', 'web', 'audit'}
    for section, options in config.SCHEMA.items():
        for key, option in options.items():
            assert key == key.lower()
            if option.default is not None:
                option.parser(option.default)
