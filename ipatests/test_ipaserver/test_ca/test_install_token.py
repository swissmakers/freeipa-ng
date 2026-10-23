#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Token, file and R-T1 install primitives (``ipaserver.ca.install``).

Kept apart from ``test_install.py``: these tests open their own NSS
databases (one NSS database per process at a time) and reset the
throwaway 389-ds, which the module-scoped first-master install there
must not see.
"""

import datetime
import os
import stat
import zoneinfo

import pytest

from ipaserver.ca import config as config_mod
from ipaserver.ca import constants, errors, install
from ipaserver.ca.clock import FixedClock
from ipaserver.ca.token import nss

from ipatests.test_ipaserver.test_ca import conftest
from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca import test_token_helpers as tok
from ipatests.test_ipaserver.test_ca.test_install import (  # noqa: F401
    CA_SUBJECT, FQDN, NOW, empty_ipaca, nss_config)
from ipatests.test_ipaserver.test_ca.test_install_data import (
    NG_PROFILE_DIR, require_tree)


@pytest.mark.ldapserver
def test_detect_dogtag_timezone(empty_ipaca, ca_config_factory, ca_keypair,
                                make_csr):
    from ipaserver.ca.token.softtoken import SoftToken
    server = empty_ipaca
    pool = server.make_pool()
    try:
        install.create_dit(pool, object())
        assert install.detect_dogtag_timezone(pool) is None
        token = SoftToken.from_keys({constants.CA_SIGNING_NICKNAME: (
            ca_keypair.private_key, ca_keypair.der)})
        require_tree()
        zones = {}
        for zone in ('Europe/Zurich', 'UTC'):
            config = nss_config(ca_config_factory, server,
                                **{'global': {'dogtag_timezone': zone,
                                              'timezone_check': 'off'}})
            runtime = sup.make_runtime(config, pool, token,
                                       FixedClock(NOW))
            install.create_host_authority(runtime)
            install.import_profiles(runtime, NG_PROFILE_DIR, None,
                                    profile_ids=['caOCSPCert'])
            csr_der, _key = make_csr('CN=OCSP %s,O=IPA.TEST' % len(zones))
            runtime.ca.issue_direct('caOCSPCert', csr_der)
            zones[zone] = runtime
            if zone == 'Europe/Zurich':
                assert install.detect_dogtag_timezone(
                    pool, host_zone='Europe/Zurich') == 'Europe/Zurich'
                # the host zone does not match: another zone is derived
                found = install.detect_dogtag_timezone(pool,
                                                       host_zone='UTC')
                assert found != 'UTC'
                assert NOW.astimezone(zoneinfo.ZoneInfo(found)).utcoffset() \
                    == datetime.timedelta(hours=2)
        # UTC and Zurich wall times mixed: no single zone explains them
        with pytest.raises(errors.ConfigError):
            install.detect_dogtag_timezone(pool, host_zone='UTC')
        with pytest.raises(errors.CAValueError):
            install.detect_dogtag_timezone(pool, sample=0)
    finally:
        pool.close()


def test_create_token_idempotent_and_pin_checked(ca_config_factory):
    tok.require_nss()
    config = ca_config_factory()
    install.create_token(config, tok.NSS_PIN)
    paths = config.paths
    assert stat.S_IMODE(os.stat(paths.password_file).st_mode) == 0o600
    assert os.path.exists(os.path.join(paths.token_dir, 'cert9.db'))
    assert stat.S_IMODE(os.stat(paths.token_dir).st_mode) == 0o750
    for name in ('cert9.db', 'key4.db'):
        assert stat.S_IMODE(os.stat(os.path.join(
            paths.token_dir, name)).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(paths.token_generation_file).st_mode) == \
        0o664
    install.create_token(config, tok.NSS_PIN)
    with pytest.raises(errors.CAValueError):
        install.create_token(config, 'another.pin')
    with pytest.raises(errors.CAValueError):
        install.create_token(config, 'bad\npin')
    with pytest.raises(errors.CAValueError):
        install.create_token(config, tok.NSS_PIN, hsm_pin='1234')
    token = nss.NSSSoftToken(config)
    try:
        key = install.generate_ca_key(token, key_size=2048)
        assert key.key_type == 'RSA' and key.key_size == 2048
        again = install.generate_ca_key(token, key_size=4096)
        assert again.key_id == key.key_id
        with pytest.raises(errors.CAValueError):
            install.generate_ca_key(token, key_type='ec')
    finally:
        token.close()


def test_create_token_hsm_entry(ca_config_factory):
    tok.require_nss()
    config = ca_config_factory({'token': {
        'type': 'pkcs11', 'module': tok.SOFTHSM_LIBRARY,
        'token_name': 'ipa-hsm'}})
    with pytest.raises(errors.CAValueError):
        install.create_token(config, tok.NSS_PIN)
    install.create_token(config, tok.NSS_PIN, hsm_pin='7531')
    stored = nss.read_password_conf(config.paths.password_file)
    assert stored == {'internal': tok.NSS_PIN, 'hardware-ipa-hsm': '7531'}


def test_install_replica_keys_from_pkcs12(ca_config_factory, ca_tmpdir):
    """A replica imports the master's keys from Custodia payloads."""
    tok.require_nss()
    from ipaserver.ca import custodia
    master = nss_config_plain(ca_config_factory)
    master_token = nss.NSSSoftToken(master)
    try:
        key = install.generate_ca_key(master_token, key_size=2048)
        ca_der = install.create_self_signed_ca(master_token, key,
                                               CA_SUBJECT, None, now=NOW)
        install.import_ca_certificate(master_token, ca_der, now=NOW)
        payload = custodia.export_pkcs12(master, constants
                                         .CA_SIGNING_NICKNAME)
    finally:
        master_token.close()
    replica_dir = os.path.join(ca_tmpdir, 'replica')
    os.makedirs(replica_dir)
    replica = config_mod.load_config(conftest.write_ca_config(replica_dir),
                                     default_conf=None)
    install.create_token(replica, 'Replica.Pin.123')
    token = nss.NSSSoftToken(replica)
    try:
        imported = install.install_replica_keys(
            replica, token, lambda nick: payload,
            nicknames=[constants.CA_SIGNING_NICKNAME])
        assert imported == [constants.CA_SIGNING_NICKNAME]
        assert token.get_certificate(constants.CA_SIGNING_NICKNAME) == \
            ca_der
        assert token.has_private_key(constants.CA_SIGNING_NICKNAME)
        assert install.install_replica_keys(
            replica, token, lambda nick: payload,
            nicknames=[constants.CA_SIGNING_NICKNAME]) == []
    finally:
        token.close()


def nss_config_plain(ca_config_factory):
    config = ca_config_factory()
    install.create_token(config, tok.NSS_PIN)
    return config


def test_write_config_and_publish_dir(ca_config_factory, ca_tmpdir):
    values = conftest.ca_config_values(ca_tmpdir)
    values['crl'] = {'daily_updates': '1:00,13:00'}
    path = os.path.join(ca_tmpdir, 'etc', 'written', 'ipa-ca.conf')
    loaded = install.write_config(values, path)
    assert loaded.crl.daily_updates == ((1, 0), (13, 0))
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o640
    assert stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode) == 0o750
    assert config_mod.load_config(path, default_conf=None).general.host == \
        FQDN
    with pytest.raises(errors.ConfigError):
        install.write_config({'global': {'bogus': '1'}}, path)
    with pytest.raises(errors.ConfigError):
        install.write_config({'ca': {'search_size_limit': '1'}},
                             os.path.join(ca_tmpdir, 'partial.conf'))
    assert not os.path.exists(os.path.join(ca_tmpdir, 'partial.conf'))
    publish = os.path.join(ca_tmpdir, 'pub', 'publish')
    assert install.setup_crl_publish_dir(publish) == publish
    assert stat.S_IMODE(os.stat(publish).st_mode) == 0o775
