#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Minimal ctypes binding of PKCS#11 v2.40 (plus NSS init arguments).

Declares the C types, the ``CK_FUNCTION_LIST`` in exact specification
order, the constants listed in ``doc/ng/ca-design.md`` 14.1 and helpers to
load a module and check return values. No Python callbacks are registered
(``CKF_OS_LOCKING_OK``). Owner: W1-token.
"""

import ctypes
import logging
import os

from ipaserver.ca import errors

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Basic types (LP64: CK_ULONG is 64 bit on EL10 x86_64/aarch64/ppc64le/s390x)
# ---------------------------------------------------------------------------

CK_ULONG = ctypes.c_ulong
CK_LONG = ctypes.c_long
CK_BYTE = ctypes.c_ubyte
CK_CHAR = CK_BYTE
CK_UTF8CHAR = CK_BYTE
CK_BBOOL = ctypes.c_ubyte
CK_FLAGS = CK_ULONG
CK_RV = CK_ULONG
CK_SLOT_ID = CK_ULONG
CK_SESSION_HANDLE = CK_ULONG
CK_OBJECT_HANDLE = CK_ULONG
CK_OBJECT_CLASS = CK_ULONG
CK_KEY_TYPE = CK_ULONG
CK_MECHANISM_TYPE = CK_ULONG
CK_ATTRIBUTE_TYPE = CK_ULONG
CK_USER_TYPE = CK_ULONG
CK_STATE = CK_ULONG
CK_VOID_PTR = ctypes.c_void_p
CK_BYTE_PTR = ctypes.POINTER(CK_BYTE)
CK_UTF8CHAR_PTR = ctypes.POINTER(CK_UTF8CHAR)
CK_ULONG_PTR = ctypes.POINTER(CK_ULONG)

CK_TRUE = 1
CK_FALSE = 0
CK_INVALID_HANDLE = 0
CK_UNAVAILABLE_INFORMATION = ctypes.c_ulong(-1).value


class CK_VERSION(ctypes.Structure):
    """``CK_VERSION``."""
    _fields_ = [('major', CK_BYTE), ('minor', CK_BYTE)]


class CK_INFO(ctypes.Structure):
    """``CK_INFO``."""
    _fields_ = [
        ('cryptokiVersion', CK_VERSION),
        ('manufacturerID', CK_UTF8CHAR * 32),
        ('flags', CK_FLAGS),
        ('libraryDescription', CK_UTF8CHAR * 32),
        ('libraryVersion', CK_VERSION),
    ]


class CK_SLOT_INFO(ctypes.Structure):
    """``CK_SLOT_INFO``."""
    _fields_ = [
        ('slotDescription', CK_UTF8CHAR * 64),
        ('manufacturerID', CK_UTF8CHAR * 32),
        ('flags', CK_FLAGS),
        ('hardwareVersion', CK_VERSION),
        ('firmwareVersion', CK_VERSION),
    ]


class CK_TOKEN_INFO(ctypes.Structure):
    """``CK_TOKEN_INFO``."""
    _fields_ = [
        ('label', CK_UTF8CHAR * 32),
        ('manufacturerID', CK_UTF8CHAR * 32),
        ('model', CK_UTF8CHAR * 16),
        ('serialNumber', CK_CHAR * 16),
        ('flags', CK_FLAGS),
        ('ulMaxSessionCount', CK_ULONG),
        ('ulSessionCount', CK_ULONG),
        ('ulMaxRwSessionCount', CK_ULONG),
        ('ulRwSessionCount', CK_ULONG),
        ('ulMaxPinLen', CK_ULONG),
        ('ulMinPinLen', CK_ULONG),
        ('ulTotalPublicMemory', CK_ULONG),
        ('ulFreePublicMemory', CK_ULONG),
        ('ulTotalPrivateMemory', CK_ULONG),
        ('ulFreePrivateMemory', CK_ULONG),
        ('hardwareVersion', CK_VERSION),
        ('firmwareVersion', CK_VERSION),
        ('utcTime', CK_CHAR * 16),
    ]


class CK_SESSION_INFO(ctypes.Structure):
    """``CK_SESSION_INFO``."""
    _fields_ = [
        ('slotID', CK_SLOT_ID),
        ('state', CK_STATE),
        ('flags', CK_FLAGS),
        ('ulDeviceError', CK_ULONG),
    ]


class CK_MECHANISM_INFO(ctypes.Structure):
    """``CK_MECHANISM_INFO``."""
    _fields_ = [
        ('ulMinKeySize', CK_ULONG),
        ('ulMaxKeySize', CK_ULONG),
        ('flags', CK_FLAGS),
    ]


class CK_ATTRIBUTE(ctypes.Structure):
    """``CK_ATTRIBUTE``."""
    _fields_ = [
        ('type', CK_ATTRIBUTE_TYPE),
        ('pValue', CK_VOID_PTR),
        ('ulValueLen', CK_ULONG),
    ]


class CK_MECHANISM(ctypes.Structure):
    """``CK_MECHANISM``."""
    _fields_ = [
        ('mechanism', CK_MECHANISM_TYPE),
        ('pParameter', CK_VOID_PTR),
        ('ulParameterLen', CK_ULONG),
    ]


class CK_RSA_PKCS_OAEP_PARAMS(ctypes.Structure):
    """``CK_RSA_PKCS_OAEP_PARAMS``."""
    _fields_ = [
        ('hashAlg', CK_MECHANISM_TYPE),
        ('mgf', CK_ULONG),
        ('source', CK_ULONG),
        ('pSourceData', CK_VOID_PTR),
        ('ulSourceDataLen', CK_ULONG),
    ]


class CK_RSA_PKCS_PSS_PARAMS(ctypes.Structure):
    """``CK_RSA_PKCS_PSS_PARAMS``."""
    _fields_ = [
        ('hashAlg', CK_MECHANISM_TYPE),
        ('mgf', CK_ULONG),
        ('sLen', CK_ULONG),
    ]


class CK_C_INITIALIZE_ARGS(ctypes.Structure):
    """``CK_C_INITIALIZE_ARGS`` (mutex callbacks always NULL)."""
    _fields_ = [
        ('CreateMutex', CK_VOID_PTR),
        ('DestroyMutex', CK_VOID_PTR),
        ('LockMutex', CK_VOID_PTR),
        ('UnlockMutex', CK_VOID_PTR),
        ('flags', CK_FLAGS),
        ('pReserved', CK_VOID_PTR),
    ]


class CK_NSS_C_INITIALIZE_ARGS(ctypes.Structure):
    """NSS ``CK_C_INITIALIZE_ARGS`` with ``LibraryParameters``
    (``pkcs11t.h`` of NSS; the softoken reads it as a C string)."""
    _fields_ = [
        ('CreateMutex', CK_VOID_PTR),
        ('DestroyMutex', CK_VOID_PTR),
        ('LockMutex', CK_VOID_PTR),
        ('UnlockMutex', CK_VOID_PTR),
        ('flags', CK_FLAGS),
        ('LibraryParameters', ctypes.c_char_p),
        ('pReserved', CK_VOID_PTR),
    ]


_F = ctypes.CFUNCTYPE
_SES = CK_SESSION_HANDLE
_OBJ = CK_OBJECT_HANDLE
_P_ATTR = ctypes.POINTER(CK_ATTRIBUTE)
_P_MECH = ctypes.POINTER(CK_MECHANISM)
_P_OBJ = ctypes.POINTER(CK_OBJECT_HANDLE)
_DATA_OUT = (_SES, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR)


class CK_FUNCTION_LIST(ctypes.Structure):
    """``CK_FUNCTION_LIST`` in exact PKCS#11 v2.40 order."""


#: (name, argument types) in ``pkcs11f.h`` order, C_Initialize ..
#: C_WaitForSlotEvent
FUNCTIONS = (
    ('C_Initialize', (CK_VOID_PTR,)),
    ('C_Finalize', (CK_VOID_PTR,)),
    ('C_GetInfo', (ctypes.POINTER(CK_INFO),)),
    ('C_GetFunctionList', (ctypes.POINTER(
        ctypes.POINTER(CK_FUNCTION_LIST)),)),
    ('C_GetSlotList', (CK_BBOOL, ctypes.POINTER(CK_SLOT_ID),
                       CK_ULONG_PTR)),
    ('C_GetSlotInfo', (CK_SLOT_ID, ctypes.POINTER(CK_SLOT_INFO))),
    ('C_GetTokenInfo', (CK_SLOT_ID, ctypes.POINTER(CK_TOKEN_INFO))),
    ('C_GetMechanismList', (CK_SLOT_ID, ctypes.POINTER(CK_MECHANISM_TYPE),
                            CK_ULONG_PTR)),
    ('C_GetMechanismInfo', (CK_SLOT_ID, CK_MECHANISM_TYPE,
                            ctypes.POINTER(CK_MECHANISM_INFO))),
    ('C_InitToken', (CK_SLOT_ID, CK_UTF8CHAR_PTR, CK_ULONG,
                     CK_UTF8CHAR_PTR)),
    ('C_InitPIN', (_SES, CK_UTF8CHAR_PTR, CK_ULONG)),
    ('C_SetPIN', (_SES, CK_UTF8CHAR_PTR, CK_ULONG, CK_UTF8CHAR_PTR,
                  CK_ULONG)),
    ('C_OpenSession', (CK_SLOT_ID, CK_FLAGS, CK_VOID_PTR, CK_VOID_PTR,
                       ctypes.POINTER(CK_SESSION_HANDLE))),
    ('C_CloseSession', (_SES,)),
    ('C_CloseAllSessions', (CK_SLOT_ID,)),
    ('C_GetSessionInfo', (_SES, ctypes.POINTER(CK_SESSION_INFO))),
    ('C_GetOperationState', (_SES, CK_BYTE_PTR, CK_ULONG_PTR)),
    ('C_SetOperationState', (_SES, CK_BYTE_PTR, CK_ULONG, _OBJ, _OBJ)),
    ('C_Login', (_SES, CK_USER_TYPE, CK_UTF8CHAR_PTR, CK_ULONG)),
    ('C_Logout', (_SES,)),
    ('C_CreateObject', (_SES, _P_ATTR, CK_ULONG, _P_OBJ)),
    ('C_CopyObject', (_SES, _OBJ, _P_ATTR, CK_ULONG, _P_OBJ)),
    ('C_DestroyObject', (_SES, _OBJ)),
    ('C_GetObjectSize', (_SES, _OBJ, CK_ULONG_PTR)),
    ('C_GetAttributeValue', (_SES, _OBJ, _P_ATTR, CK_ULONG)),
    ('C_SetAttributeValue', (_SES, _OBJ, _P_ATTR, CK_ULONG)),
    ('C_FindObjectsInit', (_SES, _P_ATTR, CK_ULONG)),
    ('C_FindObjects', (_SES, _P_OBJ, CK_ULONG, CK_ULONG_PTR)),
    ('C_FindObjectsFinal', (_SES,)),
    ('C_EncryptInit', (_SES, _P_MECH, _OBJ)),
    ('C_Encrypt', _DATA_OUT),
    ('C_EncryptUpdate', _DATA_OUT),
    ('C_EncryptFinal', (_SES, CK_BYTE_PTR, CK_ULONG_PTR)),
    ('C_DecryptInit', (_SES, _P_MECH, _OBJ)),
    ('C_Decrypt', _DATA_OUT),
    ('C_DecryptUpdate', _DATA_OUT),
    ('C_DecryptFinal', (_SES, CK_BYTE_PTR, CK_ULONG_PTR)),
    ('C_DigestInit', (_SES, _P_MECH)),
    ('C_Digest', _DATA_OUT),
    ('C_DigestUpdate', (_SES, CK_BYTE_PTR, CK_ULONG)),
    ('C_DigestKey', (_SES, _OBJ)),
    ('C_DigestFinal', (_SES, CK_BYTE_PTR, CK_ULONG_PTR)),
    ('C_SignInit', (_SES, _P_MECH, _OBJ)),
    ('C_Sign', _DATA_OUT),
    ('C_SignUpdate', (_SES, CK_BYTE_PTR, CK_ULONG)),
    ('C_SignFinal', (_SES, CK_BYTE_PTR, CK_ULONG_PTR)),
    ('C_SignRecoverInit', (_SES, _P_MECH, _OBJ)),
    ('C_SignRecover', _DATA_OUT),
    ('C_VerifyInit', (_SES, _P_MECH, _OBJ)),
    ('C_Verify', (_SES, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG)),
    ('C_VerifyUpdate', (_SES, CK_BYTE_PTR, CK_ULONG)),
    ('C_VerifyFinal', (_SES, CK_BYTE_PTR, CK_ULONG)),
    ('C_VerifyRecoverInit', (_SES, _P_MECH, _OBJ)),
    ('C_VerifyRecover', _DATA_OUT),
    ('C_DigestEncryptUpdate', _DATA_OUT),
    ('C_DecryptDigestUpdate', _DATA_OUT),
    ('C_SignEncryptUpdate', _DATA_OUT),
    ('C_DecryptVerifyUpdate', _DATA_OUT),
    ('C_GenerateKey', (_SES, _P_MECH, _P_ATTR, CK_ULONG, _P_OBJ)),
    ('C_GenerateKeyPair', (_SES, _P_MECH, _P_ATTR, CK_ULONG, _P_ATTR,
                           CK_ULONG, _P_OBJ, _P_OBJ)),
    ('C_WrapKey', (_SES, _P_MECH, _OBJ, _OBJ, CK_BYTE_PTR, CK_ULONG_PTR)),
    ('C_UnwrapKey', (_SES, _P_MECH, _OBJ, CK_BYTE_PTR, CK_ULONG, _P_ATTR,
                     CK_ULONG, _P_OBJ)),
    ('C_DeriveKey', (_SES, _P_MECH, _OBJ, _P_ATTR, CK_ULONG, _P_OBJ)),
    ('C_SeedRandom', (_SES, CK_BYTE_PTR, CK_ULONG)),
    ('C_GenerateRandom', (_SES, CK_BYTE_PTR, CK_ULONG)),
    ('C_GetFunctionStatus', (_SES,)),
    ('C_CancelFunction', (_SES,)),
    ('C_WaitForSlotEvent', (CK_FLAGS, ctypes.POINTER(CK_SLOT_ID),
                            CK_VOID_PTR)),
)

CK_FUNCTION_LIST._fields_ = [('version', CK_VERSION)] + [
    (name, _F(CK_RV, *args)) for name, args in FUNCTIONS]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# flags
CKF_TOKEN_PRESENT = 0x00000001
CKF_REMOVABLE_DEVICE = 0x00000002
CKF_HW_SLOT = 0x00000004
CKF_RNG = 0x00000001
CKF_WRITE_PROTECTED = 0x00000002
CKF_LOGIN_REQUIRED = 0x00000004
CKF_USER_PIN_INITIALIZED = 0x00000008
CKF_TOKEN_INITIALIZED = 0x00000400
CKF_LIBRARY_CANT_CREATE_OS_THREADS = 0x00000001
CKF_OS_LOCKING_OK = 0x00000002
CKF_RW_SESSION = 0x00000002
CKF_SERIAL_SESSION = 0x00000004

# users and session states
CKU_SO = 0
CKU_USER = 1
CKS_RO_PUBLIC_SESSION = 0
CKS_RO_USER_FUNCTIONS = 1
CKS_RW_PUBLIC_SESSION = 2
CKS_RW_USER_FUNCTIONS = 3
CKS_RW_SO_FUNCTIONS = 4

# object classes
CKO_DATA = 0x00000000
CKO_CERTIFICATE = 0x00000001
CKO_PUBLIC_KEY = 0x00000002
CKO_PRIVATE_KEY = 0x00000003
CKO_SECRET_KEY = 0x00000004

# certificate types
CKC_X_509 = 0x00000000

# key types
CKK_RSA = 0x00000000
CKK_DSA = 0x00000001
CKK_DH = 0x00000002
CKK_EC = 0x00000003
CKK_GENERIC_SECRET = 0x00000010
CKK_DES3 = 0x00000015
CKK_AES = 0x0000001f
#: PKCS#11 3.2
CKK_ML_DSA = 0x0000004a

# attributes
CKA_CLASS = 0x00000000
CKA_TOKEN = 0x00000001
CKA_PRIVATE = 0x00000002
CKA_LABEL = 0x00000003
CKA_APPLICATION = 0x00000010
CKA_VALUE = 0x00000011
CKA_OBJECT_ID = 0x00000012
CKA_CERTIFICATE_TYPE = 0x00000080
CKA_ISSUER = 0x00000081
CKA_SERIAL_NUMBER = 0x00000082
CKA_TRUSTED = 0x00000086
CKA_CERTIFICATE_CATEGORY = 0x00000087
CKA_KEY_TYPE = 0x00000100
CKA_SUBJECT = 0x00000101
CKA_ID = 0x00000102
CKA_SENSITIVE = 0x00000103
CKA_ENCRYPT = 0x00000104
CKA_DECRYPT = 0x00000105
CKA_WRAP = 0x00000106
CKA_UNWRAP = 0x00000107
CKA_SIGN = 0x00000108
CKA_SIGN_RECOVER = 0x00000109
CKA_VERIFY = 0x0000010a
CKA_VERIFY_RECOVER = 0x0000010b
CKA_DERIVE = 0x0000010c
CKA_START_DATE = 0x00000110
CKA_END_DATE = 0x00000111
CKA_MODULUS = 0x00000120
CKA_MODULUS_BITS = 0x00000121
CKA_PUBLIC_EXPONENT = 0x00000122
CKA_PRIVATE_EXPONENT = 0x00000123
CKA_PRIME_1 = 0x00000124
CKA_PRIME_2 = 0x00000125
CKA_EXPONENT_1 = 0x00000126
CKA_EXPONENT_2 = 0x00000127
CKA_COEFFICIENT = 0x00000128
CKA_PUBLIC_KEY_INFO = 0x00000129
CKA_VALUE_BITS = 0x00000160
CKA_VALUE_LEN = 0x00000161
CKA_EXTRACTABLE = 0x00000162
CKA_LOCAL = 0x00000163
CKA_NEVER_EXTRACTABLE = 0x00000164
CKA_ALWAYS_SENSITIVE = 0x00000165
CKA_KEY_GEN_MECHANISM = 0x00000166
CKA_MODIFIABLE = 0x00000170
CKA_COPYABLE = 0x00000171
CKA_DESTROYABLE = 0x00000172
CKA_EC_PARAMS = 0x00000180
CKA_EC_POINT = 0x00000181
CKA_ALWAYS_AUTHENTICATE = 0x00000202
CKA_WRAP_WITH_TRUSTED = 0x00000210
#: PKCS#11 3.2
CKA_PARAMETER_SET = 0x0000061d

#: attributes holding a CK_BBOOL
BOOL_ATTRIBUTES = frozenset((
    CKA_TOKEN, CKA_PRIVATE, CKA_TRUSTED, CKA_SENSITIVE, CKA_ENCRYPT,
    CKA_DECRYPT, CKA_WRAP, CKA_UNWRAP, CKA_SIGN, CKA_SIGN_RECOVER,
    CKA_VERIFY, CKA_VERIFY_RECOVER, CKA_DERIVE, CKA_EXTRACTABLE, CKA_LOCAL,
    CKA_NEVER_EXTRACTABLE, CKA_ALWAYS_SENSITIVE, CKA_MODIFIABLE,
    CKA_COPYABLE, CKA_DESTROYABLE, CKA_ALWAYS_AUTHENTICATE,
    CKA_WRAP_WITH_TRUSTED))
#: attributes holding a CK_ULONG
ULONG_ATTRIBUTES = frozenset((
    CKA_CLASS, CKA_CERTIFICATE_TYPE, CKA_CERTIFICATE_CATEGORY, CKA_KEY_TYPE,
    CKA_MODULUS_BITS, CKA_VALUE_BITS, CKA_VALUE_LEN, CKA_KEY_GEN_MECHANISM,
    CKA_PARAMETER_SET))

# mechanisms
CKM_RSA_PKCS_KEY_PAIR_GEN = 0x00000000
CKM_RSA_PKCS = 0x00000001
CKM_RSA_X_509 = 0x00000003
CKM_SHA1_RSA_PKCS = 0x00000006
CKM_RSA_PKCS_OAEP = 0x00000009
CKM_RSA_PKCS_PSS = 0x0000000d
CKM_SHA1_RSA_PKCS_PSS = 0x0000000e
#: PKCS#11 3.2
CKM_ML_DSA_KEY_PAIR_GEN = 0x0000001c
CKM_ML_DSA = 0x0000001d
CKM_SHA256_RSA_PKCS = 0x00000040
CKM_SHA384_RSA_PKCS = 0x00000041
CKM_SHA512_RSA_PKCS = 0x00000042
CKM_SHA256_RSA_PKCS_PSS = 0x00000043
CKM_SHA384_RSA_PKCS_PSS = 0x00000044
CKM_SHA512_RSA_PKCS_PSS = 0x00000045
CKM_SHA224_RSA_PKCS = 0x00000046
CKM_SHA224_RSA_PKCS_PSS = 0x00000047
CKM_DES3_KEY_GEN = 0x00000131
CKM_DES3_ECB = 0x00000132
CKM_DES3_CBC = 0x00000133
CKM_DES3_CBC_PAD = 0x00000136
CKM_SHA_1 = 0x00000220
CKM_SHA256 = 0x00000250
CKM_SHA224 = 0x00000255
CKM_SHA384 = 0x00000260
CKM_SHA512 = 0x00000270
CKM_EC_KEY_PAIR_GEN = 0x00001040
CKM_ECDSA = 0x00001041
CKM_ECDSA_SHA1 = 0x00001042
CKM_ECDSA_SHA224 = 0x00001043
CKM_ECDSA_SHA256 = 0x00001044
CKM_ECDSA_SHA384 = 0x00001045
CKM_ECDSA_SHA512 = 0x00001046
CKM_AES_KEY_GEN = 0x00001080
CKM_AES_ECB = 0x00001081
CKM_AES_CBC = 0x00001082
CKM_AES_CBC_PAD = 0x00001085
CKM_AES_KEY_WRAP = 0x00002109
CKM_AES_KEY_WRAP_PAD = 0x0000210a
CKM_AES_KEY_WRAP_KWP = 0x0000210b
CKM_VENDOR_DEFINED = 0x80000000
#: NSS vendor mechanisms (``pkcs11n.h``)
CKM_NSS = CKM_VENDOR_DEFINED | 0x4E534350
CKM_NSS_AES_KEY_WRAP = CKM_NSS + 1
CKM_NSS_AES_KEY_WRAP_PAD = CKM_NSS + 2

# mask generation functions and OAEP source
CKG_MGF1_SHA1 = 0x00000001
CKG_MGF1_SHA256 = 0x00000002
CKG_MGF1_SHA384 = 0x00000003
CKG_MGF1_SHA512 = 0x00000004
CKG_MGF1_SHA224 = 0x00000005
CKZ_DATA_SPECIFIED = 0x00000001

#: PKCS#11 3.2 ML-DSA parameter sets
CKP_ML_DSA_44 = 0x00000001
CKP_ML_DSA_65 = 0x00000002
CKP_ML_DSA_87 = 0x00000003

# return values
CKR_OK = 0x00000000
CKR_CANCEL = 0x00000001
CKR_HOST_MEMORY = 0x00000002
CKR_SLOT_ID_INVALID = 0x00000003
CKR_GENERAL_ERROR = 0x00000005
CKR_FUNCTION_FAILED = 0x00000006
CKR_ARGUMENTS_BAD = 0x00000007
CKR_NO_EVENT = 0x00000008
CKR_NEED_TO_CREATE_THREADS = 0x00000009
CKR_CANT_LOCK = 0x0000000a
CKR_ATTRIBUTE_READ_ONLY = 0x00000010
CKR_ATTRIBUTE_SENSITIVE = 0x00000011
CKR_ATTRIBUTE_TYPE_INVALID = 0x00000012
CKR_ATTRIBUTE_VALUE_INVALID = 0x00000013
CKR_ACTION_PROHIBITED = 0x0000001b
CKR_DATA_INVALID = 0x00000020
CKR_DATA_LEN_RANGE = 0x00000021
CKR_DEVICE_ERROR = 0x00000030
CKR_DEVICE_MEMORY = 0x00000031
CKR_DEVICE_REMOVED = 0x00000032
CKR_ENCRYPTED_DATA_INVALID = 0x00000040
CKR_ENCRYPTED_DATA_LEN_RANGE = 0x00000041
CKR_FUNCTION_CANCELED = 0x00000050
CKR_FUNCTION_NOT_PARALLEL = 0x00000051
CKR_FUNCTION_NOT_SUPPORTED = 0x00000054
CKR_KEY_HANDLE_INVALID = 0x00000060
CKR_KEY_SIZE_RANGE = 0x00000062
CKR_KEY_TYPE_INCONSISTENT = 0x00000063
CKR_KEY_NOT_NEEDED = 0x00000064
CKR_KEY_CHANGED = 0x00000065
CKR_KEY_NEEDED = 0x00000066
CKR_KEY_INDIGESTIBLE = 0x00000067
CKR_KEY_FUNCTION_NOT_PERMITTED = 0x00000068
CKR_KEY_NOT_WRAPPABLE = 0x00000069
CKR_KEY_UNEXTRACTABLE = 0x0000006a
CKR_MECHANISM_INVALID = 0x00000070
CKR_MECHANISM_PARAM_INVALID = 0x00000071
CKR_OBJECT_HANDLE_INVALID = 0x00000082
CKR_OPERATION_ACTIVE = 0x00000090
CKR_OPERATION_NOT_INITIALIZED = 0x00000091
CKR_PIN_INCORRECT = 0x000000a0
CKR_PIN_INVALID = 0x000000a1
CKR_PIN_LEN_RANGE = 0x000000a2
CKR_PIN_EXPIRED = 0x000000a3
CKR_PIN_LOCKED = 0x000000a4
CKR_SESSION_CLOSED = 0x000000b0
CKR_SESSION_COUNT = 0x000000b1
CKR_SESSION_HANDLE_INVALID = 0x000000b3
CKR_SESSION_PARALLEL_NOT_SUPPORTED = 0x000000b4
CKR_SESSION_READ_ONLY = 0x000000b5
CKR_SESSION_EXISTS = 0x000000b6
CKR_SESSION_READ_ONLY_EXISTS = 0x000000b7
CKR_SESSION_READ_WRITE_SO_EXISTS = 0x000000b8
CKR_SIGNATURE_INVALID = 0x000000c0
CKR_SIGNATURE_LEN_RANGE = 0x000000c1
CKR_TEMPLATE_INCOMPLETE = 0x000000d0
CKR_TEMPLATE_INCONSISTENT = 0x000000d1
CKR_TOKEN_NOT_PRESENT = 0x000000e0
CKR_TOKEN_NOT_RECOGNIZED = 0x000000e1
CKR_TOKEN_WRITE_PROTECTED = 0x000000e2
CKR_UNWRAPPING_KEY_HANDLE_INVALID = 0x000000f0
CKR_UNWRAPPING_KEY_SIZE_RANGE = 0x000000f1
CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT = 0x000000f2
CKR_USER_ALREADY_LOGGED_IN = 0x00000100
CKR_USER_NOT_LOGGED_IN = 0x00000101
CKR_USER_PIN_NOT_INITIALIZED = 0x00000102
CKR_USER_TYPE_INVALID = 0x00000103
CKR_USER_ANOTHER_ALREADY_LOGGED_IN = 0x00000104
CKR_USER_TOO_MANY_TYPES = 0x00000105
CKR_WRAPPED_KEY_INVALID = 0x00000110
CKR_WRAPPED_KEY_LEN_RANGE = 0x00000112
CKR_WRAPPING_KEY_HANDLE_INVALID = 0x00000113
CKR_WRAPPING_KEY_SIZE_RANGE = 0x00000114
CKR_WRAPPING_KEY_TYPE_INCONSISTENT = 0x00000115
CKR_RANDOM_SEED_NOT_SUPPORTED = 0x00000120
CKR_RANDOM_NO_RNG = 0x00000121
CKR_DOMAIN_PARAMS_INVALID = 0x00000130
CKR_CURVE_NOT_SUPPORTED = 0x00000140
CKR_BUFFER_TOO_SMALL = 0x00000150
CKR_SAVED_STATE_INVALID = 0x00000160
CKR_INFORMATION_SENSITIVE = 0x00000170
CKR_STATE_UNSAVEABLE = 0x00000180
CKR_CRYPTOKI_NOT_INITIALIZED = 0x00000190
CKR_CRYPTOKI_ALREADY_INITIALIZED = 0x00000191
CKR_MUTEX_BAD = 0x000001a0
CKR_MUTEX_NOT_LOCKED = 0x000001a1
CKR_NEW_PIN_MODE = 0x000001b0
CKR_NEXT_OTP = 0x000001b1
CKR_EXCEEDED_MAX_ITERATIONS = 0x000001b5
CKR_FIPS_SELF_TEST_FAILED = 0x000001b6
CKR_LIBRARY_LOAD_FAILED = 0x000001b7
CKR_PIN_TOO_WEAK = 0x000001b8
CKR_PUBLIC_KEY_INVALID = 0x000001b9
CKR_FUNCTION_REJECTED = 0x00000200
CKR_VENDOR_DEFINED = 0x80000000

_RV_NAMES = {value: name for name, value in sorted(globals().items())
             if name.startswith('CKR_') and isinstance(value, int)}

#: return values meaning a wrong or unusable PIN
PIN_ERRORS = frozenset((CKR_PIN_INCORRECT, CKR_PIN_INVALID,
                        CKR_PIN_LEN_RANGE, CKR_PIN_EXPIRED, CKR_PIN_LOCKED,
                        CKR_USER_PIN_NOT_INITIALIZED))
#: return values meaning the module or token is gone (HTTP 503)
NOT_READY_ERRORS = frozenset((CKR_CRYPTOKI_NOT_INITIALIZED,
                              CKR_TOKEN_NOT_PRESENT, CKR_DEVICE_REMOVED,
                              CKR_TOKEN_NOT_RECOGNIZED))
#: return values after which a session must not be reused
SESSION_FATAL_ERRORS = frozenset((
    CKR_SESSION_HANDLE_INVALID, CKR_SESSION_CLOSED, CKR_DEVICE_ERROR,
    CKR_DEVICE_REMOVED, CKR_TOKEN_NOT_PRESENT, CKR_OPERATION_ACTIVE,
    CKR_GENERAL_ERROR, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_DEVICE_MEMORY,
    CKR_HOST_MEMORY))
#: return values meaning a cached handle or login state became stale
STALE_ERRORS = frozenset((
    CKR_OBJECT_HANDLE_INVALID, CKR_KEY_HANDLE_INVALID,
    CKR_SESSION_HANDLE_INVALID, CKR_SESSION_CLOSED,
    CKR_USER_NOT_LOGGED_IN, CKR_WRAPPING_KEY_HANDLE_INVALID,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID))


def rv_name(rv):
    """Return the ``CKR_*`` name of a return value (hex if unknown)."""
    name = _RV_NAMES.get(rv)
    if name is not None:
        return name
    if rv & CKR_VENDOR_DEFINED:
        return 'CKR_VENDOR_DEFINED+0x%x' % (rv & ~CKR_VENDOR_DEFINED)
    return '0x%08x' % rv


def make_error(rv, function):
    """Return the ``errors.TokenError`` subclass instance for *rv*.

    ``CKR_PIN_*`` -> :class:`~ipaserver.ca.errors.TokenLoginError`,
    ``CKR_MECHANISM_INVALID`` ->
    :class:`~ipaserver.ca.errors.MechanismNotSupported`, a missing token
    or module -> :class:`~ipaserver.ca.errors.TokenNotReady`, anything
    else :class:`~ipaserver.ca.errors.PKCS11Error`. Every instance
    carries ``rv``, ``function`` and ``rv_name``; the message is
    ``"<function> failed: <CKR name>"``.
    """
    name = rv_name(rv)
    if rv in PIN_ERRORS:
        exc = errors.TokenLoginError('%s failed: %s' % (function, name))
    elif rv == CKR_MECHANISM_INVALID:
        exc = errors.MechanismNotSupported('%s failed: %s'
                                           % (function, name))
    elif rv in NOT_READY_ERRORS:
        exc = errors.TokenNotReady('%s failed: %s' % (function, name))
    else:
        return errors.PKCS11Error(rv, function, name)
    exc.rv = rv
    exc.function = function
    exc.rv_name = name
    return exc


def check(rv, function):
    """Raise the matching ``errors.TokenError`` subclass unless CKR_OK."""
    if rv != CKR_OK:
        raise make_error(rv, function)


def error_rv(exc):
    """Return the PKCS#11 return value carried by *exc* (or None)."""
    return getattr(exc, 'rv', None)


def load_library(path, function_list_symbol='C_GetFunctionList'):
    """dlopen *path* (RTLD_LOCAL) and return ``(cdll, function_list)``.

    :param function_list_symbol: entry point (NSS FIPS mode uses
        ``FC_GetFunctionList``)
    :raises TokenError: when the library or ``C_GetFunctionList`` fails
    """
    if not isinstance(path, str) or not os.path.isabs(path) or \
            '\x00' in path:
        raise errors.TokenError("PKCS#11 module path must be absolute")
    if not os.path.isfile(path):
        raise errors.TokenError("PKCS#11 module %s does not exist" % path)
    try:
        lib = ctypes.CDLL(path, mode=os.RTLD_LOCAL | os.RTLD_NOW)
    except OSError as e:
        raise errors.TokenError("cannot load PKCS#11 module %s: %s"
                                % (path, e))
    try:
        entry = getattr(lib, function_list_symbol)
    except AttributeError:
        raise errors.TokenError("%s has no %s" % (path,
                                                  function_list_symbol))
    entry.restype = CK_RV
    entry.argtypes = (ctypes.POINTER(ctypes.POINTER(CK_FUNCTION_LIST)),)
    flist = ctypes.POINTER(CK_FUNCTION_LIST)()
    rv = entry(ctypes.byref(flist))
    if rv != CKR_OK or not flist:
        raise errors.TokenError("%s of %s failed: %s"
                                % (function_list_symbol, path,
                                   rv_name(rv)))
    major = flist.contents.version.major
    if major not in (2, 3):
        raise errors.TokenError("unsupported PKCS#11 version %d.%d of %s"
                                % (major, flist.contents.version.minor,
                                   path))
    return lib, flist


class Mechanism:
    """A mechanism with its parameter structure.

    The parameter object is referenced by this instance for the lifetime
    of the call that uses it.
    """

    __slots__ = ('mechanism', 'parameter', '_keep')

    def __init__(self, mechanism, parameter=None):
        if isinstance(mechanism, bool) or not isinstance(mechanism, int):
            raise errors.CAValueError("mechanism must be an int")
        self.mechanism = mechanism
        self.parameter = parameter
        self._keep = None

    @classmethod
    def with_iv(cls, mechanism, iv):
        """Mechanism whose parameter is an IV octet string."""
        if not isinstance(iv, (bytes, bytearray)):
            raise errors.CAValueError("IV must be bytes")
        return cls(mechanism, bytes(iv))

    @classmethod
    def oaep(cls, hash_mechanism, mgf):
        """``CKM_RSA_PKCS_OAEP`` with empty label."""
        params = CK_RSA_PKCS_OAEP_PARAMS(hash_mechanism, mgf,
                                         CKZ_DATA_SPECIFIED, None, 0)
        return cls(CKM_RSA_PKCS_OAEP, params)

    @classmethod
    def pss(cls, mechanism, hash_mechanism, mgf, salt_length):
        """An RSA-PSS mechanism with explicit parameters."""
        return cls(mechanism, CK_RSA_PKCS_PSS_PARAMS(hash_mechanism, mgf,
                                                     salt_length))

    def to_c(self):
        """Return a ``CK_MECHANISM`` (keeps the parameter alive)."""
        param = self.parameter
        if param is None:
            self._keep = None
            return CK_MECHANISM(self.mechanism, None, 0)
        if isinstance(param, bytes):
            buf = ctypes.create_string_buffer(param, len(param))
            self._keep = buf
            return CK_MECHANISM(self.mechanism, ctypes.cast(buf,
                                                            CK_VOID_PTR),
                                len(param))
        self._keep = param
        return CK_MECHANISM(self.mechanism,
                            ctypes.cast(ctypes.pointer(param), CK_VOID_PTR),
                            ctypes.sizeof(param))

    def __repr__(self):
        return 'Mechanism(0x%x)' % self.mechanism


def as_mechanism(mechanism):
    """Accept an int or a :class:`Mechanism`."""
    if isinstance(mechanism, Mechanism):
        return mechanism
    return Mechanism(mechanism)


def build_template(template):
    """Return ``(CK_ATTRIBUTE array, count, keepalive)`` for a template.

    :param template: dict or sequence of ``(CKA, value)``; values are
        bool (CK_BBOOL), int (CK_ULONG), bytes or str (UTF-8)
    """
    items = list(template.items()) if isinstance(template, dict) \
        else list(template)
    array = (CK_ATTRIBUTE * max(len(items), 1))()
    keep = []
    for i, (attr, value) in enumerate(items):
        if isinstance(attr, bool) or not isinstance(attr, int):
            raise errors.CAValueError("attribute type must be an int")
        if isinstance(value, bool):
            buf = CK_BBOOL(CK_TRUE if value else CK_FALSE)
            size = ctypes.sizeof(buf)
        elif isinstance(value, int):
            if value < 0:
                raise errors.CAValueError("negative CK_ULONG attribute")
            buf = CK_ULONG(value)
            size = ctypes.sizeof(buf)
        elif isinstance(value, (bytes, bytearray, str)):
            data = value.encode('utf-8') if isinstance(value, str) \
                else bytes(value)
            buf = ctypes.create_string_buffer(data, max(len(data), 1))
            size = len(data)
        else:
            raise errors.CAValueError("unsupported attribute value type %s"
                                      % type(value).__name__)
        keep.append(buf)
        array[i].type = attr
        array[i].pValue = ctypes.cast(ctypes.pointer(buf), CK_VOID_PTR)
        array[i].ulValueLen = size
    return array, len(items), keep


def decode_attribute(attr, raw):
    """Decode raw attribute bytes by attribute type."""
    if attr in BOOL_ATTRIBUTES:
        return bool(raw and raw[0])
    if attr in ULONG_ATTRIBUTES:
        if len(raw) != ctypes.sizeof(CK_ULONG):
            raise errors.TokenError("unexpected CK_ULONG attribute size")
        return CK_ULONG.from_buffer_copy(raw).value
    return raw


def fixed_string(value):
    """Decode a blank padded ``CK_UTF8CHAR`` array."""
    return bytes(value).decode('utf-8', 'replace').rstrip(' \x00')
