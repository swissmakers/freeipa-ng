#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Regression tests for the cleanup of py2 and old-library compatibility code
in ipaserver (no server needed).
"""

import abc
import base64
import inspect
import xml.etree.ElementTree

import dns.name
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

pytestmark = pytest.mark.tier0


class TestDCERPC:
    @pytest.fixture(autouse=True)
    def dcerpc(self):
        self.dcerpc = pytest.importorskip('ipaserver.dcerpc')

    def test_create_trusted_domain_relax(self):
        lsa_utils = pytest.importorskip('samba.lsa_utils')
        assert (self.dcerpc.CreateTrustedDomainRelax is
                lsa_utils.CreateTrustedDomainRelax)

    def test_ldap_control(self):
        import ldap.controls
        assert self.dcerpc.LDAPControl is ldap.controls.RequestControl
        assert issubclass(self.dcerpc.ExtendedDNControl,
                          ldap.controls.RequestControl)

    def test_enforce_smb_encryption(self):
        from samba import credentials

        class FakeCreds:
            def __init__(self):
                self.calls = []

            def set_smb_encryption(self, value):
                self.calls.append(value)

        creds = FakeCreds()
        self.dcerpc.enforce_smb_encryption(creds)
        assert creds.calls == [credentials.SMB_ENCRYPTION_REQUIRED]

        creds = credentials.Credentials()
        self.dcerpc.enforce_smb_encryption(creds)
        assert (creds.get_smb_encryption() ==
                credentials.SMB_ENCRYPTION_REQUIRED)

    def test_string_to_array(self):
        assert self.dcerpc.string_to_array(b'\x00\x7f\xff') == [0, 127, 255]
        assert self.dcerpc.string_to_array('ab') == [97, 98]

    def test_generate_auth(self):
        from samba import ndr
        from samba.dcerpc import drsblobs, lsa

        secret = u'Secret123ž'
        inst = object.__new__(self.dcerpc.TrustDomainInstance)
        inst.generate_auth(secret)

        blob = inst.auth_inoutblob
        assert isinstance(blob, drsblobs.trustAuthInOutBlob)
        assert blob.count == 1
        assert blob.current.count == 1
        auth = blob.current.array[0]
        assert auth.AuthType == lsa.TRUST_AUTH_TYPE_CLEAR
        password = bytes(auth.AuthInfo.password)
        assert password == secret.encode('utf-16-le')
        assert auth.AuthInfo.size == len(password)
        # only the blob for CreateTrustedDomainRelax is generated
        assert not hasattr(inst, 'auth_info')
        # the blob must be NDR-packable as CreateTrustedDomainRelax does
        assert ndr.ndr_pack(blob)


def test_odsmgr_etree():
    from ipaserver.dnssec import odsmgr

    assert odsmgr.etree.fromstring is xml.etree.ElementTree.fromstring
    assert odsmgr.etree.tostring is xml.etree.ElementTree.tostring
    assert odsmgr.etree.ParseError is xml.etree.ElementTree.ParseError
    # get_ods_zonelist() relies on this to detect OpenDNSSEC 2 output
    with pytest.raises(xml.etree.ElementTree.ParseError):
        odsmgr.ODSZoneListReader(
            "Exported zonelist to /etc/opendnssec/zonelist.xml successfully")


def test_odsbase_abstract():
    from ipaserver.dnssec import _odsbase

    assert isinstance(_odsbase.AbstractODSDBConnection, abc.ABCMeta)
    assert isinstance(_odsbase.AbstractODSSignerConn, abc.ABCMeta)
    with pytest.raises(TypeError):
        _odsbase.AbstractODSDBConnection()
    with pytest.raises(TypeError):
        _odsbase.AbstractODSSignerConn(None)


def test_servroles_metaclass():
    from ipaserver import servroles

    assert isinstance(servroles.LDAPBasedProperty, abc.ABCMeta)
    assert isinstance(servroles.BaseServerRole, abc.ABCMeta)
    assert servroles.BaseServerRole.__abstractmethods__ == frozenset(
        ['create_search_params', 'get_result_from_entries'])
    with pytest.raises(TypeError):
        servroles.BaseServerRole(u'attr_server', u'name')

    # instantiated like this by freeipa-healthcheck
    role = servroles.ADtrustBasedRole(u'ad_trust_agent_server',
                                      u'AD trust agent')
    assert role.attr_name == u'ad_trust_agent_server'
    role = servroles.ServiceBasedRole(u'ad_trust_controller_server',
                                      u'AD trust controller',
                                      component_services=['ADTRUST'])
    assert role.component_services == ['ADTRUST']


def test_bindmgr_zone_dir_name():
    # bindmgr pulls in ipaserver.install, which needs the pki module
    bindmgr = pytest.importorskip('ipaserver.dnssec.bindmgr')

    mgr = object.__new__(bindmgr.BINDMgr)
    assert mgr.get_zone_dir_name(dns.name.root) == '@'
    assert mgr.get_zone_dir_name(
        dns.name.from_text('Ex_ample-1.COM.')) == 'ex_ample-1.com'
    assert mgr.get_zone_dir_name(
        dns.name.from_text(r'a\.b\@c.example.')) == 'a%2Eb%40c.example'


def test_p11helper_unicode_char_array():
    p11helper = pytest.importorskip('ipaserver.p11helper')

    params = list(
        inspect.signature(p11helper.unicode_to_char_array).parameters)
    assert params == ['unicode']
    value = u'master-ž'
    array, length = p11helper.unicode_to_char_array(value)
    assert length == len(value.encode('utf-8'))
    assert p11helper.char_array_to_unicode(array, length) == value


class TestPasskeyValidation:
    @pytest.fixture(autouse=True)
    def baseuser(self):
        from ipaserver.plugins import baseuser
        self.baseuser = baseuser

    def _pubkey(self):
        key = ec.generate_private_key(ec.SECP256R1())
        der = key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(der).decode('ascii')

    def test_valid(self):
        mapping = u'passkey:{},{}'.format(
            base64.b64encode(b'credential-id').decode('ascii'),
            self._pubkey())
        assert self.baseuser.validate_passkey(None, mapping) is None

    def test_invalid_key(self):
        mapping = u'passkey:{},{}'.format(
            base64.b64encode(b'credential-id').decode('ascii'),
            base64.b64encode(b'not a key').decode('ascii'))
        assert self.baseuser.validate_passkey(None, mapping) == (
            '"%s" is not a valid passkey mapping, invalid key' % mapping)
