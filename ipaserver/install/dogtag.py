#
# Copyright (C) 2016  FreeIPA Contributors see COPYING for license
#

"""
Installer knobs common to the CA and KRA installers
"""

from ipalib.install import service
from ipapython.install.core import knob
from ipaserver.install.dogtaginstance import PKIIniLoader


class DogtagInstallInterface(service.ServiceInstallInterface):
    """
    Interface common to the CA and KRA installers

    The name is kept for the installers and ansible-freeipa that build on
    it; the IPA CA is the native ``ipaserver.ca``.
    """

    pki_config_override = knob(
        str, None,
        cli_names='--pki-config-override',
        description="Path to ini file with config overrides.",
    )

    @pki_config_override.validator
    def pki_config_override(self, value):
        if value is not None:
            PKIIniLoader.verify_pki_config_override(value)
