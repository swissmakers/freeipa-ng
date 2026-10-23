#
# Copyright (C) 2021 FreeIPA Contributors see COPYING for license
#

import os
import shutil

from unittest.mock import patch

from ipapython.ipautil import run
import pytest

from ipahealthcheck.core import constants
from ipahealthcheck.core import main


def test_pre_check_unconfigured(capsys):
    """An unconfigured IPA server is refused with a message"""
    checks = main.IPAChecks([], constants.CONFIG_FILE)
    with patch('ipahealthcheck.core.main.is_ipa_configured',
               return_value=False):
        assert checks.pre_check() == 1
    assert 'IPA server is not configured' in capsys.readouterr().out


def test_pre_check_configured():
    """A configured IPA server passes the pre-check"""
    checks = main.IPAChecks([], constants.CONFIG_FILE)
    with patch('ipahealthcheck.core.main.is_ipa_configured',
               return_value=True):
        assert checks.pre_check() is None


def test_main_requires_root():
    """The effective user id (not the group id) must be root"""
    with patch.object(main.os, 'geteuid', return_value=1000), \
            patch.object(main.os, 'getegid', return_value=0):
        with pytest.raises(SystemExit) as e:
            main.main()
    assert 'You must be root' in str(e.value)


@pytest.mark.skipif(
    shutil.which('ipa-healthcheck') is None or os.geteuid() != 0,
    reason='needs an installed ipa-healthcheck and root'
)
def test_version():
    """
    Test the --version option
    """
    output = run(['ipa-healthcheck', '--version'], env=os.environ)
    assert 'ipahealthcheck' in output.raw_output.decode('utf-8')
