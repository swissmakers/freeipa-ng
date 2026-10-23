#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Shared helpers of the ipahealthcheck.ca source."""

from datetime import datetime, timezone
import json

from base import BaseTest
from unittest.mock import Mock, patch
from util import CAInstance

from ipahealthcheck.core import config
from ipahealthcheck.core.plugin import Results
from ipahealthcheck.ca import plugin
from ipahealthcheck.ca.plugin import (
    CARegistry, ToolResult, ca_token_pin_file, parse_tool_datetime,
    read_token_pin, run_ipa_ca)

from ipaplatform.paths import paths
from ipapython.ipautil import _RunResult


def test_run_ipa_ca_json():
    """--json output is parsed, also with exit code 1"""
    report = {'healthy': False, 'ldap': {'error': 'down'}}
    with patch('ipapython.ipautil.run',
               Mock(return_value=_RunResult(json.dumps(report), '', 1))) \
            as mock_run:
        result = run_ipa_ca(('status', '--json'))
    mock_run.assert_called_once_with(
        [paths.IPA_CA_TOOL, 'status', '--json'], raiseonerr=False,
        capture_output=True, capture_error=True)
    assert result.returncode == 1
    assert result.data == report


def test_run_ipa_ca_no_json():
    """Garbage on stdout gives no data and keeps the error text"""
    with patch('ipapython.ipautil.run',
               Mock(return_value=_RunResult(
                   'Traceback', 'ipa-ca: error: invalid configuration: x\n',
                   1))):
        result = run_ipa_ca(('status', '--json'))
    assert result.data is None
    assert result.message == 'ipa-ca: error: invalid configuration: x'


def test_run_ipa_ca_text_command():
    """Commands without --json are not parsed"""
    with patch('ipapython.ipautil.run',
               Mock(return_value=_RunResult('{"a": 1}', '', 0))):
        result = run_ipa_ca(('config-check',))
    assert result.data is None
    assert result.output == '{"a": 1}'


def test_run_ipa_ca_missing_tool():
    with patch('ipapython.ipautil.run',
               Mock(side_effect=FileNotFoundError(2, 'No such file'))):
        result = run_ipa_ca(('status', '--json'))
    assert result.returncode is None
    assert result.data is None
    assert 'No such file' in result.message


def test_tool_result_message():
    assert ToolResult(1, None, '', '').message == 'ipa-ca exited with 1'
    assert ToolResult(1, None, 'out\nlast', '').message == 'last'


def test_parse_tool_datetime():
    assert parse_tool_datetime('2026-10-23T10:00:00Z') == \
        datetime(2026, 10, 23, 10, 0, 0, tzinfo=timezone.utc)
    assert parse_tool_datetime(None) is None
    assert parse_tool_datetime('yesterday') is None


def test_read_token_pin(tmp_path):
    pwfile = tmp_path / 'password.conf'
    pwfile.write_text('internal=Secret1\nhardware-hsm=Se=cret2\n')
    with patch.object(paths, 'IPA_CA_PASSWORD_CONF', str(pwfile)):
        assert read_token_pin(None) == 'Secret1'
        assert read_token_pin('internal') == 'Secret1'
        assert read_token_pin('hsm') == 'Se=cret2'
        assert read_token_pin('other') is None
        pinfile = ca_token_pin_file('hsm')
        try:
            with open(pinfile.name) as f:
                assert f.read() == 'Se=cret2'
        finally:
            pinfile.close()
        assert ca_token_pin_file('other') is None


def test_ca_token_pin_file_unreadable(tmp_path):
    with patch.object(paths, 'IPA_CA_PASSWORD_CONF',
                      str(tmp_path / 'missing')):
        assert ca_token_pin_file(None) is None


def test_dogtag_ca_configured():
    """The sysrestore module pki-tomcatd marks an unconverted Dogtag CA"""
    sstore = Mock()
    sstore.has_state.return_value = True
    with patch('ipalib.install.sysrestore.StateFile',
               Mock(return_value=sstore)):
        assert plugin.dogtag_ca_configured() is True
    sstore.has_state.assert_called_once_with('pki-tomcatd')


class TestCARegistry(BaseTest):
    # no check runs here, nothing for BaseTest.tearDown to inspect
    results = Results()

    @patch('ipaserver.install.cainstance.CAInstance')
    def test_ca_configured(self, mock_ca):
        mock_ca.return_value = CAInstance(True)
        registry = CARegistry()
        registry.initialize(object(), config.Config())
        assert registry.ca_configured is True

        mock_ca.return_value = CAInstance(False)
        registry.initialize(object(), config.Config())
        assert registry.ca_configured is False

    @patch('ipaserver.install.cainstance.CAInstance')
    def test_tool_results_cached(self, mock_ca):
        """One ipa-ca run per argument list and healthcheck run"""
        mock_ca.return_value = CAInstance(True)
        registry = CARegistry()
        registry.initialize(object(), config.Config())
        with patch('ipahealthcheck.ca.plugin.run_ipa_ca',
                   Mock(return_value=ToolResult(0, {}, '{}', ''))) as run:
            registry.ipa_ca('status', '--json')
            registry.ipa_ca('status', '--json')
            registry.ipa_ca('crl-status', '--json')
            assert run.call_count == 2
            # a new run starts with an empty cache
            registry.initialize(object(), config.Config())
            registry.ipa_ca('status', '--json')
            assert run.call_count == 3

    @patch('ipaserver.install.cainstance.CAInstance')
    def test_ca_config_loaded_once(self, mock_ca):
        mock_ca.return_value = CAInstance(True)
        registry = CARegistry()
        registry.initialize(object(), config.Config())
        loaded = object()
        with patch('ipaserver.ca.config.load_config',
                   Mock(return_value=loaded)) as load:
            assert registry.ca_config() is loaded
            assert registry.ca_config() is loaded
        load.assert_called_once_with(paths.IPA_CA_CONF)
