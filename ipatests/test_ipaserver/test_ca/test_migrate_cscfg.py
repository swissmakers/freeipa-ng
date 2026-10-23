#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""CS.cfg parsing and the CS.cfg -> ``ipa-ca.conf`` translation table of
the Dogtag conversion (``doc/ng/integration-plan.md`` 4.4).

The input is the CS.cfg of the reference oracle ``dogtag1`` (FreeIPA
4.13.4, Dogtag 11.9, CRL generator, KRA, ACME) and variants of it.
"""

import datetime
import os

import pytest

from ipaserver.ca import config as config_mod
from ipaserver.ca import errors
from ipaserver.ca import install
from ipaserver.ca import migrate

from ipatests.test_ipaserver.test_ca.test_migrate import (
    DOMAIN, FQDN, PIN, REALM, CLONE_CRL, _write, codes, cs_cfg_text,
    env_factory, fixture_text, proxy_text)

# pytest fixture re-exported from test_migrate
__all__ = ['env_factory']


@pytest.fixture
def make(env_factory):
    """``make(**tree) -> (env, values, findings)``: translate a tree."""
    def translate(timezone='UTC', **tree):
        env = env_factory(**tree)
        state = migrate.detect()
        state.ldap_facts(env.ldap)
        values, findings = migrate._translate(env.api, state, timezone,
                                              env.layout, state.facts)
        return env, values, findings
    return translate


class TestParsers:
    def test_cs_cfg(self):
        cfg = migrate.parse_cs_cfg(
            '# comment\n\nca.a=1\nca.b = two=2 \nca.empty=\nca.a=3\n')
        assert cfg == {'ca.a': '3', 'ca.b': 'two=2', 'ca.empty': ''}

    def test_cs_cfg_rejects_lines_without_value(self):
        with pytest.raises(errors.CAValueError):
            migrate.parse_cs_cfg('ca.a=1\nbroken line\n')

    def test_oracle_cs_cfg(self):
        cfg = migrate.parse_cs_cfg(fixture_text('ca-CS.cfg'))
        assert cfg['ca.crl.MasterCRL.dailyUpdates'] == '1:00'
        assert cfg['ca.signing.tokenname'] == 'internal'
        assert len(cfg) > 1000

    def test_certmonger_file(self):
        text = ('id=1\nkey_pin=secret\ncert_pin=other\ncert=-----BEGIN\n'
                ' MIIB\n -----END\nca_name=IPA\n')
        assert migrate.parse_certmonger_file(text) == {
            'id': '1', 'cert': '-----BEGIN', 'ca_name': 'IPA'}

    def test_oracle_certmonger_requests(self):
        base = os.path.join('certmonger', 'requests')
        names = sorted(os.listdir(os.path.join(
            os.path.dirname(__file__), 'data', 'migrate', base)))
        parsed = [migrate.parse_certmonger_file(
            fixture_text(os.path.join(base, n))) for n in names]
        assert len(parsed) == 12
        assert all('key_pin' not in p for p in parsed)
        assert sum(p.get('ca_name') == 'dogtag-ipa-ca-renew-agent'
                   for p in parsed) == 9


class TestCRLRole:
    def test_oracle_is_generator(self):
        cfg = migrate.parse_cs_cfg(fixture_text('ca-CS.cfg'))
        assert migrate.dogtag_crl_master(cfg, proxy_text(True)) is True

    def test_clone(self):
        cfg = migrate.parse_cs_cfg(cs_cfg_text(CLONE_CRL))
        assert migrate.dogtag_crl_master(cfg, proxy_text(False)) is False

    def test_clone_without_status_interval(self):
        overrides = dict(CLONE_CRL, **{'ca.certStatusUpdateInterval': None})
        cfg = migrate.parse_cs_cfg(cs_cfg_text(overrides))
        assert migrate.dogtag_crl_master(cfg, proxy_text(False)) is False

    @pytest.mark.parametrize('overrides,generator', [
        ({'ca.crl.MasterCRL.enableCRLCache': None}, True),
        ({'ca.crl.MasterCRL.enableCRLUpdates': 'false'}, True),
        ({'ca.certStatusUpdateInterval': '0'}, True),
        (CLONE_CRL, True),
        ({}, False),
    ])
    def test_inconsistent(self, overrides, generator):
        cfg = migrate.parse_cs_cfg(cs_cfg_text(overrides))
        with pytest.raises(migrate.InconsistentCRLConfig):
            migrate.dogtag_crl_master(cfg, proxy_text(generator))

    def test_missing_proxy_file(self):
        cfg = migrate.parse_cs_cfg(fixture_text('ca-CS.cfg'))
        with pytest.raises(migrate.InconsistentCRLConfig):
            migrate.dogtag_crl_master(cfg, None)


#: ipa-ca.conf values of the oracle (only the translated keys; [paths]
#: holds the temporary root and is checked separately)
ORACLE_VALUES = {
    'global': {'realm': REALM, 'domain': DOMAIN, 'host': FQDN,
               'basedn': 'dc=ipa,dc=test', 'dogtag_timezone': 'UTC'},
    'ca': {'signing_algorithm': 'SHA256withRSA', 'default_ocsp_uri': '',
           'enable_past_ca_time': 'false',
           'enable_past_ca_time_ca_cert': 'false',
           'transit_max_records': '1000000', 'transit_page_size': '200'},
    'crl': {'daily_updates': '1:00', 'update_interval': '240m',
            'next_update_grace_period': '0m',
            'include_expired_certs': 'false', 'signing_algorithm': '',
            'ext_authority_key_identifier': 'true',
            'ext_crl_number': 'true', 'ext_crl_reason': 'true',
            'ext_invalidity_date': 'true',
            'ext_issuing_distribution_point': 'false', 'page_size': '100',
            'publish': 'true', 'latest_link': 'true',
            'link_extension': 'bin', 'timestamp': 'local'},
    'ocsp': {'enabled': 'true', 'responder_id': 'by_key',
             'signing_algorithm': ''},
    'acme': {'wildcard': 'false'},
    'audit': {'enabled': 'true', 'signed': 'false'},
    'pruning': {'enabled': 'true', 'owner': 'ipara'},
    'kra': {'ephemeral_requests': 'true',
            'storage_session_key_wrap': 'rsa'},
}


class TestTranslation:
    def test_oracle(self, make):
        env, values, findings = make()
        paths_section = values.pop('paths')
        assert values == ORACLE_VALUES
        assert paths_section['token_dir'] == env.layout.ca_token_dir
        assert paths_section['publish_dir'] == env.layout.publish_dir
        assert codes(findings) == []

    def test_oracle_round_trip(self, make, tmp_path):
        env, values, _findings = make()
        path = str(tmp_path / 'ipa-ca.conf')
        install.write_config(values, path=path)
        config = config_mod.load_config(path, default_conf=None)
        assert config.timezone is datetime.timezone.utc
        assert config.crl.daily_updates == ((1, 0),)
        assert config.crl.update_interval == 240 * 60
        assert config.crl.next_update_grace_period == 0
        assert config.ca.cert_status_update_interval == 600
        assert config.ocsp_url == 'http://ipa-ca.%s/ca/ocsp' % DOMAIN
        assert config.acme_base_url == 'https://%s/acme' % FQDN
        assert config.audit.signed is False
        assert config.pruning.enabled is True
        assert config.kra.ephemeral_requests is True
        assert config.token.type == 'nss'
        assert config.paths.password_file == env.layout.ca_password_conf

    def test_public_translate(self, env_factory):
        env = env_factory()
        state = migrate.detect()
        values = migrate.translate(env.api, state, 'Europe/Zurich')
        assert values['global']['dogtag_timezone'] == 'Europe/Zurich'
        with pytest.raises(errors.CAValueError):
            migrate.translate(env.api, state, 'local')

    def test_custom_ocsp_uri_and_algorithms(self, make):
        _env, values, _findings = make(ca_overrides={
            'ca.defaultOcspUri': 'http://ocsp.example.test/ca/ocsp',
            'ca.signing.defaultSigningAlgorithm': 'SHA384withRSA',
            'ca.crl.MasterCRL.signingAlgorithm': 'SHA512withRSA',
            'ca.ocsp_signing.defaultSigningAlgorithm': 'SHA384withRSA',
            'ca.byName': 'true',
            'ca.ocspRejectAlgorithms': 'SHA1withRSA,MD5withRSA',
            'ca.enablePastCATime': 'true',
        })
        assert values['ca']['default_ocsp_uri'] == \
            'http://ocsp.example.test/ca/ocsp'
        assert values['ca']['signing_algorithm'] == 'SHA384withRSA'
        assert values['crl']['signing_algorithm'] == 'SHA512withRSA'
        assert values['ocsp']['signing_algorithm'] == ''
        assert values['ocsp']['responder_id'] == 'by_name'
        assert values['ocsp']['reject_algorithms'] == \
            'SHA1withRSA,MD5withRSA'
        assert values['ca']['enable_past_ca_time'] == 'true'

    def test_crl_schedule(self, make):
        _env, values, findings = make(ca_overrides={
            'ca.crl.MasterCRL.enableDailyUpdates': 'false',
            'ca.crl.MasterCRL.enableUpdateInterval': 'true',
            'ca.crl.MasterCRL.autoUpdateInterval': '60',
            'ca.crl.MasterCRL.nextUpdateGracePeriod': '15',
            'ca.crl.MasterCRL.includeExpiredCerts': 'true',
            'ca.crl.pageSize': '500',
        })
        assert values['crl']['daily_updates'] == ''
        assert values['crl']['update_interval'] == '60m'
        assert values['crl']['next_update_grace_period'] == '15m'
        assert values['crl']['include_expired_certs'] == 'true'
        assert values['crl']['page_size'] == '500'
        assert codes(findings) == []

    def test_crl_interval_off(self, make):
        _env, values, _findings = make(ca_overrides={
            'ca.crl.MasterCRL.enableUpdateInterval': 'false'})
        assert values['crl']['update_interval'] == '0'

    def test_weekly_crl_schedule(self, make):
        _env, values, findings = make(ca_overrides={
            'ca.crl.MasterCRL.dailyUpdates': '1:00;2:00'})
        assert values['crl']['daily_updates'] == '1:00'
        assert codes(findings, 'warning') == ['NGMIG-108']

    def test_crl_extensions(self, make):
        _env, values, _findings = make(ca_overrides={
            'ca.crl.MasterCRL.extension.CRLReason.enable': 'false',
            'ca.crl.MasterCRL.extension.IssuingDistributionPoint.enable':
                'true',
        })
        assert values['crl']['ext_crl_reason'] == 'false'
        assert values['crl']['ext_issuing_distribution_point'] == 'true'

    def test_publishing(self, make):
        _env, values, findings = make(ca_overrides={
            'ca.publish.rule.instance.FileCrlRule.enable': 'false',
            'ca.publish.publisher.instance.FileBaseCRLPublisher.'
            'latestCrlLink': 'false',
            'ca.publish.publisher.instance.FileBaseCRLPublisher.'
            'crlLinkExt': 'crl',
            'ca.publish.publisher.instance.FileBaseCRLPublisher.'
            'timeStamp': 'GMT',
        })
        assert values['crl']['publish'] == 'false'
        assert values['crl']['latest_link'] == 'false'
        assert values['crl']['link_extension'] == 'crl'
        assert values['crl']['timestamp'] == 'utc'
        assert codes(findings) == []

    def test_unsupported_publishing(self, make):
        _env, values, findings = make(ca_overrides={
            'ca.publish.publisher.instance.FileBaseCRLPublisher.'
            'crlLinkExt': 'txt',
            'ca.publish.publisher.instance.FileBaseCRLPublisher.'
            'directory': '/srv/crl',
            'ca.publish.publisher.instance.FileBaseCRLPublisher.'
            'zipCRLs': 'true',
            'ca.publish.rule.instance.LdapCrlRule.enable': 'true',
        })
        assert values['crl']['link_extension'] == 'bin'
        warnings = codes(findings, 'warning')
        assert warnings.count('NGMIG-108') == 1
        assert warnings.count('NGMIG-106') == 1
        assert warnings.count('NGMIG-103') == 2

    def test_hsm(self, make):
        env, values, _findings = make(
            ca_overrides={'ca.signing.tokenname': 'softhsm_token'},
            hsm_config='softhsm_token;/usr/lib64/pkcs11/libsofthsm2.so',
            password_text='internal=%s\nreplicationdb=z\n'
                          'hardware-softhsm_token=y\n' % PIN)
        assert values['token'] == {
            'type': 'pkcs11', 'module': '/usr/lib64/pkcs11/libsofthsm2.so',
            'token_name': 'softhsm_token'}
        assert migrate.detect().token_passwords() == {
            'internal': PIN, 'hardware-softhsm_token': 'y'}
        assert ('nssdb_listing', env.layout.dogtag_alias_dir,
                'softhsm_token') in env.ops.calls

    def test_hsm_token_mismatch(self, env_factory):
        env = env_factory(
            ca_overrides={'ca.signing.tokenname': 'softhsm_token'},
            hsm_config='other;/usr/lib64/pkcs11/libsofthsm2.so')
        state = migrate.detect()
        state.ldap_facts(env.ldap)
        with pytest.raises(errors.CAValueError):
            migrate._translate(env.api, state, 'UTC', env.layout,
                               state.facts)

    def test_acme(self, make):
        env, values, findings = make()
        engine = fixture_text('acme-engine.conf').replace(
            'policy.wildcard=false', 'policy.wildcard=true').replace(
            'baseURL=https://dogtag1.ipa.test/acme',
            'baseURL=https://acme.ipa.test/acme')
        engine += ('policy.retention.nonces.length=10\n'
                   'policy.retention.nonces.unit=MINUTES\n'
                   'policy.retention.pendingOrders.length=1\n'
                   'policy.retention.pendingOrders.unit=HOURS\n'
                   'policy.retention.validOrders.length=2\n'
                   'policy.retention.validOrders.unit=HOURS\n'
                   'policy.retention.certificates.length=7\n'
                   'policy.retention.certificates.unit=DAYS\n')
        _write(env.layout.acme_engine, engine)
        _write(env.layout.acme_issuer, fixture_text(
            'acme-issuer.conf').replace('profile=acmeIPAServerCert',
                                        'profile=acmeCustom'))
        state = migrate.detect()
        state.ldap_facts(env.ldap)
        values, findings = migrate._translate(env.api, state, 'UTC',
                                              env.layout, state.facts)
        assert values['acme'] == {
            'wildcard': 'true', 'base_url': 'https://acme.ipa.test/acme',
            'profile': 'acmeCustom', 'nonce_retention': '600s',
            'order_retention': '7200s', 'certificate_retention': '604800s'}
        # pendingOrders and validOrders differ: the longest wins (warned)
        assert codes(findings, 'warning') == ['NGMIG-108']
        config_mod.render_config(values)

    def test_without_acme(self, make):
        _env, values, _findings = make(acme=False)
        assert 'acme' not in values

    def test_audit(self, make):
        _env, values, _findings = make(ca_overrides={
            'log.instance.SignedAudit.enable': 'false',
            'log.instance.SignedAudit.logSigning': 'true'})
        assert values['audit'] == {'enabled': 'false', 'signed': 'true'}

    def test_pruning(self, make):
        _env, values, findings = make(ca_overrides={
            'jobsScheduler.job.pruning.cron': '0 2 * * 1-5',
            'jobsScheduler.job.pruning.certRetentionTime': '6',
            'jobsScheduler.job.pruning.certRetentionUnit': 'month',
            'jobsScheduler.job.pruning.requestRetentionTime': '12',
            'jobsScheduler.job.pruning.requestRetentionUnit': 'hour',
            'jobsScheduler.job.pruning.certSearchSizeLimit': '5000',
            'jobsScheduler.job.pruning.requestSearchTimeLimit': '30',
        })
        pruning = values['pruning']
        assert pruning['enabled'] == 'true'
        assert pruning['schedule'] == '0 2 * * 1,2,3,4,5'
        assert pruning['cert_retention'] == '180d'
        assert pruning['request_retention'] == '1d'
        assert pruning['cert_search_size_limit'] == '5000'
        assert pruning['request_search_time_limit'] == '30'
        # month is approximated, 12 hours is below the native minimum
        assert codes(findings, 'warning') == ['NGMIG-108', 'NGMIG-108']
        config_mod.render_config(values)

    def test_pruning_untranslatable_cron(self, make):
        _env, values, findings = make(ca_overrides={
            'jobsScheduler.job.pruning.cron': '*/5 * * * *'})
        assert 'schedule' not in values['pruning']
        assert codes(findings, 'warning') == ['NGMIG-108']

    def test_pruning_disabled_without_random_serials(self, make):
        _env, values, findings = make(rsn=None)
        assert values['pruning']['enabled'] == 'false'
        assert 'NGMIG-105' in codes(findings, 'warning')

    def test_pruning_scheduler_off(self, make):
        _env, values, _findings = make(ca_overrides={
            'jobsScheduler.enabled': 'false'})
        assert values['pruning']['enabled'] == 'false'

    def test_kra_oaep(self, make):
        _env, values, _findings = make(kra_overrides={
            'keyWrap.useOAEP': 'true'})
        assert values['kra']['storage_session_key_wrap'] == 'rsa-oaep'

    def test_without_kra(self, make):
        _env, values, _findings = make(kra=False)
        assert 'kra' not in values

    @pytest.mark.parametrize('key,value', [
        ('ca.crl.MasterCRL.alwaysUpdate', 'true'),
        ('ca.crl.MasterCRL.extension.DeltaCRLIndicator.enable', 'true'),
        ('ca.scep.enable', 'true'),
        ('ca.notification.certIssued.enabled', 'true'),
        ('ca.certTransparency.mode', 'enabled'),
    ])
    def test_unknown_settings(self, make, key, value):
        _env, _values, findings = make(ca_overrides={key: value})
        warnings = [f for f in findings if f.code == 'NGMIG-103']
        assert len(warnings) == 1
        assert '%s=%s' % (key, value) in warnings[0].message

    def test_unknown_kra_setting(self, make):
        _env, _values, findings = make(kra_overrides={
            'kra.noOfRequiredRecoveryAgents': '2'})
        assert codes(findings) == ['NGMIG-103']

    def test_other_issuing_point_and_jobs(self, make):
        _env, _values, findings = make(ca_overrides={
            'ca.crl.DeltaCRL.class': 'com.netscape.ca.CRLIssuingPoint',
            'jobsScheduler.job.unpublishExpiredCerts.enabled': 'true',
        })
        messages = [f.message for f in findings if f.code == 'NGMIG-103']
        assert any('DeltaCRL' in m for m in messages)
        assert any('unpublishExpiredCerts' in m for m in messages)

    def test_invalid_values_fall_back(self, make):
        _env, values, findings = make(ca_overrides={
            'ca.crl.pageSize': 'many',
            'ca.enablePastCATime': 'maybe'})
        assert 'page_size' not in values['crl']
        assert values['ca']['enable_past_ca_time'] == 'false'
        assert codes(findings) == ['NGMIG-108', 'NGMIG-108']

    def test_clone_status_interval_not_translated(self, make):
        _env, values, _findings = make(crl_generator=False)
        assert 'cert_status_update_interval' not in values['ca']

    def test_status_interval(self, make):
        _env, values, _findings = make(ca_overrides={
            'ca.certStatusUpdateInterval': '300'})
        assert values['ca']['cert_status_update_interval'] == '300'

    def test_layout_config_paths_are_empty_on_the_platform(self):
        # the platform layout uses the ipa-ca.conf defaults
        values = {field: config_mod.SCHEMA['paths'][key].default
                  for key, field in migrate.CONFIG_PATHS}
        fields = {name: '/unused/' + name
                  for name, _constant in migrate.LAYOUT_FIELDS}
        fields.update(values)
        layout = migrate.Layout(**fields)
        assert layout.config_paths() == {}

    def test_cron_text(self):
        assert migrate._cron_text('0 0 * * 0') == '0 0 * * 0'
        assert migrate._cron_text('5 1,2 1-3 * *') == '5 1,2 1,2,3 * *'
        for bad in ('0 0 * *', '0 0 * * mon', '0 5-1 * * *'):
            with pytest.raises(ValueError):
                migrate._cron_text(bad)
