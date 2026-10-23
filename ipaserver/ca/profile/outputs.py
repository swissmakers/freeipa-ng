#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Profile output plugins (descriptors only).

``P/ca/src/main/java/com/netscape/cms/profile/output/{CertOutput,
PKCS7Output}.java``. The REST API returns certificates through the
CertRequestInfo/CertData resources, so outputs only describe themselves
(profile ``describe``); the enrollment template carries no outputs
(``GOLD/rest/certrequests/01``). ``doc/ng/ca-design.md`` 15.7.
Owner: W1-profile.
"""

import logging

from ipaserver.ca import errors
from ipaserver.ca.profile import _messages
from ipaserver.ca.profile._base import descriptor

logger = logging.getLogger(__name__)

SYNTAX_PRETTY_PRINT = 'pretty_print'


class ProfileOutput:
    """Base class of profile outputs."""

    class_id = None
    java_class = None
    NAME_KEY = 'CMS_PROFILE_OUTPUT_CERT_NAME'
    TEXT_KEY = 'CMS_PROFILE_OUTPUT_CERT_TEXT'
    VALUES = ()

    def __init__(self, output_id, params):
        if not isinstance(params, dict):
            raise errors.CAValueError("output parameters must be a dict")
        self.output_id = output_id
        self.params = dict(params)

    @property
    def name(self):
        """``getName`` (English)."""
        return _messages.text(self.NAME_KEY)

    def text(self):
        """``getText`` (English)."""
        return _messages.text(self.TEXT_KEY)

    def value_names(self):
        """``getValueNames`` in Dogtag order."""
        return [name for name, _desc in self.VALUES]

    def descriptor(self):
        """Return the ProfileOutput JSON entry of this output."""
        return {
            'id': self.output_id,
            'name': self.name,
            'classId': self.class_id,
            'attributes': [{'name': name, 'Value': '',
                            'Descriptor': desc.to_dict()}
                           for name, desc in self.VALUES],
        }


class CertOutput(ProfileOutput):
    """``certOutputImpl``: pretty printed and base64 certificate."""

    class_id = 'certOutputImpl'
    java_class = 'CertOutput'
    VALUES = (
        ('pretty_cert', descriptor(SYNTAX_PRETTY_PRINT, None,
                                   'CMS_PROFILE_OUTPUT_CERT_PP')),
        ('b64_cert', descriptor(SYNTAX_PRETTY_PRINT, None,
                                'CMS_PROFILE_OUTPUT_CERT_B64')),
    )


class PKCS7Output(ProfileOutput):
    """``pkcs7OutputImpl``: pretty printed certificate and PKCS #7."""

    class_id = 'pkcs7OutputImpl'
    java_class = 'PKCS7Output'
    VALUES = (
        ('pretty_cert', descriptor(SYNTAX_PRETTY_PRINT, None,
                                   'CMS_PROFILE_OUTPUT_CERT_PP')),
        ('pkcs7', descriptor(SYNTAX_PRETTY_PRINT, None,
                             'CMS_PROFILE_OUTPUT_PKCS7_B64')),
    )


#: class_id -> ProfileOutput subclass
OUTPUTS = {cls.class_id: cls for cls in (CertOutput, PKCS7Output)}
