#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""PKCS#11 module, sessions and the per-process session pool.

``C_Initialize`` happens in the process that uses the module (never
inherited across ``fork()``); sessions are pooled and used by one thread
at a time (``doc/ng/ca-design.md`` 5.3, 14.2). Owner: W1-token.

A library can be initialised only once per process (PKCS#11 v2.40
5.4); :class:`PKCS11Module` objects of the same library and init
parameters therefore share one process-wide initialisation (reference
counted), and a second set of parameters for the same library (e.g. two
NSS databases) is refused while the first is in use. In a forked child
the inherited state is discarded: the child initialises the library
again (calling ``C_Finalize`` first when the library still reports
itself initialised, e.g. SoftHSM without ``reset_on_fork``) and never
uses handles of the parent.
"""

import atexit
import contextlib
import ctypes
import logging
import os
import threading
import time

from ipaserver.ca import errors
from ipaserver.ca.token import pkcs11 as p11

logger = logging.getLogger(__name__)

MAX_FIND_OBJECTS = 10000
MAX_RANDOM = 1 << 20
MAX_OUTPUT = 1 << 26
DEFAULT_POOL_SIZE = 8
MAX_POOL_SIZE = 64
#: seconds a thread waits for a free pooled session
POOL_WAIT_TIMEOUT = 30.0

_registry_lock = threading.Lock()
#: (realpath, entry point) -> _Library of this process
_registry = {}
_hooks = {'registered': False}


class _Library:
    """Process-wide initialisation state of one PKCS#11 library."""

    __slots__ = ('pid', 'parameters', 'refs', 'lib', 'flist', 'owned',
                 'args')

    def __init__(self, pid, parameters, lib, flist, owned, args):
        self.pid = pid
        self.parameters = parameters
        self.refs = 1
        self.lib = lib
        self.flist = flist
        self.owned = owned
        self.args = args


def _after_fork_in_child():
    """Drop the inherited registry lock state (fork hook)."""
    global _registry_lock
    _registry_lock = threading.Lock()


def _atexit_finalize():
    """``C_Finalize`` every library initialised by this process."""
    pid = os.getpid()
    for entry in list(_registry.values()):
        if entry.pid == pid and entry.owned:
            try:
                entry.flist.contents.C_Finalize(None)
            except Exception:  # interpreter shutdown
                pass
    _registry.clear()


def _register_hooks():
    if not _hooks['registered']:
        _hooks['registered'] = True
        os.register_at_fork(after_in_child=_after_fork_in_child)
        atexit.register(_atexit_finalize)


class SlotInfo:
    """Slot and token description."""

    __slots__ = ('slot_id', 'description', 'manufacturer', 'token_label',
                 'token_present', 'flags')

    def __init__(self, slot_id, description, manufacturer, token_label,
                 token_present, flags):
        self.slot_id = slot_id
        self.description = description
        self.manufacturer = manufacturer
        self.token_label = token_label
        self.token_present = token_present
        self.flags = flags

    def __repr__(self):
        return 'SlotInfo(%d, %r, %r)' % (self.slot_id, self.description,
                                         self.token_label)


class PKCS11Module:
    """A loaded PKCS#11 library.

    :param path: library path
    :param init_parameters: bytes passed as NSS ``LibraryParameters``
    :param function_list_symbol: entry point name
    """

    def __init__(self, path, init_parameters=None,
                 function_list_symbol='C_GetFunctionList'):
        if not isinstance(path, str) or not os.path.isabs(path):
            raise errors.CAValueError("PKCS#11 module path must be "
                                      "absolute")
        if init_parameters is not None:
            if not isinstance(init_parameters, bytes) or \
                    b'\x00' in init_parameters:
                raise errors.CAValueError("init parameters must be bytes "
                                          "without NUL")
        self.path = path
        self.init_parameters = init_parameters
        self.function_list_symbol = function_list_symbol
        self.initialized_pid = None
        self._lock = threading.RLock()
        self._entry = None
        self._closed = False
        self._mechanisms = {}
        self._token_flags = {}

    # -- lifecycle ---------------------------------------------------------

    def _key(self):
        return (os.path.realpath(self.path), self.function_list_symbol)

    def _init_args(self):
        if self.init_parameters is not None:
            return p11.CK_NSS_C_INITIALIZE_ARGS(
                None, None, None, None, p11.CKF_OS_LOCKING_OK,
                self.init_parameters, None)
        return p11.CK_C_INITIALIZE_ARGS(None, None, None, None,
                                        p11.CKF_OS_LOCKING_OK, None)

    def initialize(self):
        """``C_Initialize`` once per process (idempotent).

        :raises TokenNotReady: when called in a process other than the one
            that first initialised this object
        """
        with self._lock:
            pid = os.getpid()
            if self._closed:
                raise errors.TokenNotReady("PKCS#11 module %s was finalized"
                                           % self.path)
            if self.initialized_pid is not None:
                if self.initialized_pid != pid:
                    raise errors.TokenNotReady(
                        "PKCS#11 module %s was initialised in another "
                        "process" % self.path)
                return
            _register_hooks()
            with _registry_lock:
                self._entry = self._acquire(pid)
            self.initialized_pid = pid

    def _acquire(self, pid):
        key = self._key()
        entry = _registry.get(key)
        inherited = False
        if entry is not None:
            if entry.pid == pid:
                if entry.parameters != self.init_parameters:
                    raise errors.TokenError(
                        "PKCS#11 module %s is already initialised in this "
                        "process with different parameters" % self.path)
                entry.refs += 1
                return entry
            # inherited from the parent: never touch its handles
            del _registry[key]
            inherited = True
        lib, flist = p11.load_library(self.path, self.function_list_symbol)
        args = self._init_args()
        rv = flist.contents.C_Initialize(ctypes.byref(args))
        owned = True
        if rv == p11.CKR_CRYPTOKI_ALREADY_INITIALIZED:
            if inherited:
                logger.debug("re-initialising %s after fork", self.path)
                flist.contents.C_Finalize(None)
                rv = flist.contents.C_Initialize(ctypes.byref(args))
            elif self.init_parameters is not None:
                raise errors.TokenError(
                    "PKCS#11 module %s was initialised by another component "
                    "of this process; its parameters are unknown"
                    % self.path)
            else:
                logger.warning("PKCS#11 module %s is already initialised "
                               "by another component of this process",
                               self.path)
                rv = p11.CKR_OK
                owned = False
        p11.check(rv, 'C_Initialize')
        entry = _Library(pid, self.init_parameters, lib, flist, owned, args)
        _registry[self._key()] = entry
        return entry

    def finalize(self):
        """``C_Finalize`` (only in the initialising process)."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            entry = self._entry
            self._entry = None
            if entry is None or self.initialized_pid != os.getpid():
                return
            with _registry_lock:
                entry.refs -= 1
                if entry.refs > 0:
                    return
                if _registry.get(self._key()) is entry:
                    del _registry[self._key()]
                if entry.owned:
                    rv = entry.flist.contents.C_Finalize(None)
                    if rv not in (p11.CKR_OK,
                                  p11.CKR_CRYPTOKI_NOT_INITIALIZED):
                        logger.warning("C_Finalize of %s failed: %s",
                                       self.path, p11.rv_name(rv))

    @property
    def closed(self):
        """True after :meth:`finalize`."""
        return self._closed

    def functions(self):
        """Return the function list of this process.

        :raises TokenNotReady: when not initialised in this process
        """
        entry = self._entry
        if entry is None or self._closed or \
                self.initialized_pid != os.getpid():
            raise errors.TokenNotReady("PKCS#11 module %s is not "
                                       "initialised in this process"
                                       % self.path)
        return entry.flist.contents

    # -- slots -------------------------------------------------------------

    def info(self):
        """Return ``CK_INFO`` as a dict."""
        info = p11.CK_INFO()
        p11.check(self.functions().C_GetInfo(ctypes.byref(info)),
                  'C_GetInfo')
        return {
            'cryptoki_version': (info.cryptokiVersion.major,
                                 info.cryptokiVersion.minor),
            'manufacturer': p11.fixed_string(info.manufacturerID),
            'description': p11.fixed_string(info.libraryDescription),
            'library_version': (info.libraryVersion.major,
                                info.libraryVersion.minor),
        }

    def slots(self, token_present=True):
        """Return a list of :class:`SlotInfo`."""
        f = self.functions()
        count = p11.CK_ULONG(0)
        present = p11.CK_TRUE if token_present else p11.CK_FALSE
        p11.check(f.C_GetSlotList(present, None, ctypes.byref(count)),
                  'C_GetSlotList')
        ids = (p11.CK_SLOT_ID * max(count.value, 1))()
        p11.check(f.C_GetSlotList(present, ids, ctypes.byref(count)),
                  'C_GetSlotList')
        result = []
        for slot_id in ids[:count.value]:
            info = p11.CK_SLOT_INFO()
            p11.check(f.C_GetSlotInfo(slot_id, ctypes.byref(info)),
                      'C_GetSlotInfo')
            has_token = bool(info.flags & p11.CKF_TOKEN_PRESENT)
            label = None
            flags = 0
            if has_token:
                token = p11.CK_TOKEN_INFO()
                rv = f.C_GetTokenInfo(slot_id, ctypes.byref(token))
                if rv == p11.CKR_OK:
                    label = p11.fixed_string(token.label)
                    flags = token.flags
                elif rv not in (p11.CKR_TOKEN_NOT_PRESENT,
                                p11.CKR_TOKEN_NOT_RECOGNIZED):
                    p11.check(rv, 'C_GetTokenInfo')
            result.append(SlotInfo(
                slot_id, p11.fixed_string(info.slotDescription),
                p11.fixed_string(info.manufacturerID), label, has_token,
                flags))
        return result

    def find_slot(self, token_label):
        """Return the slot id of the token labelled *token_label*.

        :param token_label: label or tuple of acceptable labels (the
            first label that exists wins)
        :raises TokenError: when no such token exists
        """
        labels = (token_label,) if isinstance(token_label, str) \
            else tuple(token_label)
        slots = self.slots(token_present=True)
        for label in labels:
            for slot in slots:
                if slot.token_label == label:
                    with self._lock:
                        self._token_flags[slot.slot_id] = slot.flags
                    return slot.slot_id
        raise errors.TokenError("token %s not found in %s"
                                % (' or '.join(repr(x) for x in labels),
                                   self.path))

    def token_flags(self, slot_id):
        """``CK_TOKEN_INFO.flags`` of the token in *slot_id*."""
        with self._lock:
            flags = self._token_flags.get(slot_id)
        if flags is None:
            token = p11.CK_TOKEN_INFO()
            p11.check(self.functions().C_GetTokenInfo(slot_id,
                                                      ctypes.byref(token)),
                      'C_GetTokenInfo')
            flags = token.flags
            with self._lock:
                self._token_flags[slot_id] = flags
        return flags

    def mechanisms(self, slot_id):
        """Return the frozenset of mechanisms of *slot_id* (cached)."""
        with self._lock:
            cached = self._mechanisms.get(slot_id)
        if cached is not None:
            return cached
        f = self.functions()
        count = p11.CK_ULONG(0)
        rv = f.C_GetMechanismList(slot_id, None, ctypes.byref(count))
        if rv != p11.CKR_OK:
            logger.debug("C_GetMechanismList failed: %s", p11.rv_name(rv))
            result = frozenset()
        else:
            items = (p11.CK_MECHANISM_TYPE * max(count.value, 1))()
            p11.check(f.C_GetMechanismList(slot_id, items,
                                           ctypes.byref(count)),
                      'C_GetMechanismList')
            result = frozenset(items[:count.value])
        with self._lock:
            self._mechanisms[slot_id] = result
        return result

    def open_session(self, slot_id, read_write=False):
        """Open a new :class:`Session`."""
        flags = p11.CKF_SERIAL_SESSION
        if read_write:
            flags |= p11.CKF_RW_SESSION
        handle = p11.CK_SESSION_HANDLE(0)
        p11.check(self.functions().C_OpenSession(
            slot_id, flags, None, None, ctypes.byref(handle)),
            'C_OpenSession')
        return Session(self, slot_id, handle.value, read_write)

    def __repr__(self):
        return 'PKCS11Module(%r)' % self.path


def _buffer(data):
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise errors.CAValueError("data must be bytes")
    data = bytes(data)
    buf = (p11.CK_BYTE * max(len(data), 1)).from_buffer_copy(
        data if data else b'\x00')
    return buf, len(data)


class Session:
    """One PKCS#11 session (not thread-safe; use through SessionPool)."""

    def __init__(self, module, slot_id, handle, read_write):
        self.module = module
        self.slot_id = slot_id
        self.handle = handle
        self.read_write = read_write
        self.pid = os.getpid()
        self.closed = False

    def _f(self):
        if self.closed:
            raise errors.TokenNotReady("PKCS#11 session is closed")
        if self.pid != os.getpid():
            raise errors.TokenNotReady("PKCS#11 session belongs to another "
                                       "process")
        return self.module.functions()

    def login(self, pin):
        """``C_Login`` as CKU_USER; already-logged-in is not an error."""
        if not isinstance(pin, (bytes, bytearray)):
            raise errors.CAValueError("PIN must be bytes")
        buf = (p11.CK_UTF8CHAR * max(len(pin), 1)).from_buffer_copy(
            bytes(pin) if pin else b'\x00')
        try:
            rv = self._f().C_Login(self.handle, p11.CKU_USER, buf, len(pin))
        finally:
            ctypes.memset(buf, 0, ctypes.sizeof(buf))
        if rv == p11.CKR_USER_ALREADY_LOGGED_IN:
            return
        p11.check(rv, 'C_Login')

    def info(self):
        """Return ``(state, flags)`` of ``C_GetSessionInfo``."""
        info = p11.CK_SESSION_INFO()
        p11.check(self._f().C_GetSessionInfo(self.handle,
                                             ctypes.byref(info)),
                  'C_GetSessionInfo')
        return info.state, info.flags

    def logged_in(self):
        """True when the session is in a user state."""
        state = self.info()[0]
        return state in (p11.CKS_RO_USER_FUNCTIONS,
                         p11.CKS_RW_USER_FUNCTIONS)

    def find_objects(self, template, limit=64):
        """Return object handles matching *template* (dict CKA -> value)."""
        if isinstance(limit, bool) or not isinstance(limit, int) or \
                not 1 <= limit <= MAX_FIND_OBJECTS:
            raise errors.CAValueError("invalid find limit %r" % (limit,))
        f = self._f()
        array, count, _keep = p11.build_template(template)
        p11.check(f.C_FindObjectsInit(self.handle, array, count),
                  'C_FindObjectsInit')
        result = []
        try:
            batch = min(limit, 64)
            handles = (p11.CK_OBJECT_HANDLE * batch)()
            found = p11.CK_ULONG(0)
            while len(result) < limit:
                want = min(batch, limit - len(result))
                p11.check(f.C_FindObjects(self.handle, handles, want,
                                          ctypes.byref(found)),
                          'C_FindObjects')
                if not found.value:
                    break
                result.extend(handles[:found.value])
        finally:
            rv = f.C_FindObjectsFinal(self.handle)
            if rv != p11.CKR_OK:
                logger.debug("C_FindObjectsFinal: %s", p11.rv_name(rv))
        return result

    def get_attributes(self, handle, attribute_types):
        """Return ``{CKA: value}`` for *handle*.

        Values are bool, int or bytes by attribute type; attributes the
        token does not reveal (sensitive or invalid) map to None.
        """
        types = list(attribute_types)
        if not types:
            return {}
        f = self._f()
        array = (p11.CK_ATTRIBUTE * len(types))()
        for i, attr in enumerate(types):
            array[i].type = attr
            array[i].pValue = None
            array[i].ulValueLen = 0
        rv = f.C_GetAttributeValue(self.handle, handle, array, len(types))
        if rv not in (p11.CKR_OK, p11.CKR_ATTRIBUTE_SENSITIVE,
                      p11.CKR_ATTRIBUTE_TYPE_INVALID):
            p11.check(rv, 'C_GetAttributeValue')
        buffers = []
        for i in range(len(types)):
            size = array[i].ulValueLen
            if size == p11.CK_UNAVAILABLE_INFORMATION or size > MAX_OUTPUT:
                buffers.append(None)
                array[i].pValue = None
                array[i].ulValueLen = 0
                continue
            buf = (p11.CK_BYTE * max(size, 1))()
            buffers.append(buf)
            array[i].pValue = ctypes.cast(buf, p11.CK_VOID_PTR)
            array[i].ulValueLen = size
        fetch = [i for i, b in enumerate(buffers) if b is not None]
        if fetch:
            rv = f.C_GetAttributeValue(self.handle, handle, array,
                                       len(types))
            if rv not in (p11.CKR_OK, p11.CKR_ATTRIBUTE_SENSITIVE,
                          p11.CKR_ATTRIBUTE_TYPE_INVALID):
                p11.check(rv, 'C_GetAttributeValue')
        result = {}
        for i, attr in enumerate(types):
            buf = buffers[i]
            size = array[i].ulValueLen
            if buf is None or size == p11.CK_UNAVAILABLE_INFORMATION:
                result[attr] = None
                continue
            result[attr] = p11.decode_attribute(attr, bytes(buf)[:size])
        return result

    def set_attributes(self, handle, template):
        """``C_SetAttributeValue``."""
        array, count, _keep = p11.build_template(template)
        p11.check(self._f().C_SetAttributeValue(self.handle, handle, array,
                                                count),
                  'C_SetAttributeValue')

    def create_object(self, template):
        """``C_CreateObject``; returns the handle."""
        array, count, _keep = p11.build_template(template)
        obj = p11.CK_OBJECT_HANDLE(0)
        p11.check(self._f().C_CreateObject(self.handle, array, count,
                                           ctypes.byref(obj)),
                  'C_CreateObject')
        return obj.value

    def destroy_object(self, handle):
        """``C_DestroyObject``."""
        p11.check(self._f().C_DestroyObject(self.handle, handle),
                  'C_DestroyObject')

    def generate_key_pair(self, mechanism, public_template,
                          private_template):
        """``C_GenerateKeyPair``; returns ``(public, private)`` handles."""
        mech = p11.as_mechanism(mechanism)
        c_mech = mech.to_c()
        pub, pub_count, _k1 = p11.build_template(public_template)
        priv, priv_count, _k2 = p11.build_template(private_template)
        pub_h = p11.CK_OBJECT_HANDLE(0)
        priv_h = p11.CK_OBJECT_HANDLE(0)
        p11.check(self._f().C_GenerateKeyPair(
            self.handle, ctypes.byref(c_mech), pub, pub_count, priv,
            priv_count, ctypes.byref(pub_h), ctypes.byref(priv_h)),
            'C_GenerateKeyPair')
        return pub_h.value, priv_h.value

    def generate_key(self, mechanism, template):
        """``C_GenerateKey``; returns the handle."""
        mech = p11.as_mechanism(mechanism)
        c_mech = mech.to_c()
        array, count, _keep = p11.build_template(template)
        obj = p11.CK_OBJECT_HANDLE(0)
        p11.check(self._f().C_GenerateKey(self.handle, ctypes.byref(c_mech),
                                          array, count, ctypes.byref(obj)),
                  'C_GenerateKey')
        return obj.value

    def _two_call(self, function, name, *args):
        """Run a ``(..., out, out_len)`` function with a size query.

        Some mechanisms (NSS AES key wrap with padding) report a size
        that is too small for the work buffer; ``CKR_BUFFER_TOO_SMALL``
        (which does not end an active operation) is retried with a
        larger buffer.
        """
        size = p11.CK_ULONG(0)
        p11.check(function(*args, None, ctypes.byref(size)), name)
        capacity = size.value
        for _attempt in range(3):
            if capacity > MAX_OUTPUT:
                # the operation is still active: the session must be
                # dropped
                exc = errors.TokenError("%s output too large" % name)
                exc.discard_session = True
                raise exc
            out = (p11.CK_BYTE * max(capacity, 1))()
            size = p11.CK_ULONG(capacity)
            rv = function(*args, out, ctypes.byref(size))
            if rv != p11.CKR_BUFFER_TOO_SMALL:
                p11.check(rv, name)
                return bytes(out)[:size.value]
            capacity = max(size.value, capacity + 64)
        exc = p11.make_error(p11.CKR_BUFFER_TOO_SMALL, name)
        exc.discard_session = True
        raise exc

    def _operate(self, init, init_name, final, final_name, mechanism, key,
                 data):
        mech = p11.as_mechanism(mechanism)
        c_mech = mech.to_c()
        p11.check(init(self.handle, ctypes.byref(c_mech), key), init_name)
        buf, length = _buffer(data)
        return self._two_call(final, final_name, self.handle, buf, length)

    def sign(self, mechanism, key, data):
        """``C_SignInit`` + ``C_Sign`` (two-call size query)."""
        f = self._f()
        return self._operate(f.C_SignInit, 'C_SignInit', f.C_Sign, 'C_Sign',
                             mechanism, key, data)

    def verify(self, mechanism, key, data, signature):
        """``C_VerifyInit`` + ``C_Verify``; returns True or False."""
        f = self._f()
        mech = p11.as_mechanism(mechanism)
        c_mech = mech.to_c()
        p11.check(f.C_VerifyInit(self.handle, ctypes.byref(c_mech), key),
                  'C_VerifyInit')
        buf, length = _buffer(data)
        sig, sig_len = _buffer(signature)
        rv = f.C_Verify(self.handle, buf, length, sig, sig_len)
        if rv in (p11.CKR_SIGNATURE_INVALID, p11.CKR_SIGNATURE_LEN_RANGE):
            return False
        p11.check(rv, 'C_Verify')
        return True

    def encrypt(self, mechanism, key, data):
        """``C_EncryptInit`` + ``C_Encrypt``."""
        f = self._f()
        return self._operate(f.C_EncryptInit, 'C_EncryptInit', f.C_Encrypt,
                             'C_Encrypt', mechanism, key, data)

    def decrypt(self, mechanism, key, data):
        """``C_DecryptInit`` + ``C_Decrypt``."""
        f = self._f()
        return self._operate(f.C_DecryptInit, 'C_DecryptInit', f.C_Decrypt,
                             'C_Decrypt', mechanism, key, data)

    def wrap_key(self, mechanism, wrapping_key, key):
        """``C_WrapKey``."""
        f = self._f()
        mech = p11.as_mechanism(mechanism)
        c_mech = mech.to_c()
        return self._two_call(f.C_WrapKey, 'C_WrapKey', self.handle,
                              ctypes.byref(c_mech), wrapping_key, key)

    def unwrap_key(self, mechanism, unwrapping_key, wrapped, template):
        """``C_UnwrapKey``; returns the new handle."""
        f = self._f()
        mech = p11.as_mechanism(mechanism)
        c_mech = mech.to_c()
        buf, length = _buffer(wrapped)
        array, count, _keep = p11.build_template(template)
        obj = p11.CK_OBJECT_HANDLE(0)
        p11.check(f.C_UnwrapKey(self.handle, ctypes.byref(c_mech),
                                unwrapping_key, buf, length, array, count,
                                ctypes.byref(obj)),
                  'C_UnwrapKey')
        return obj.value

    def generate_random(self, length):
        """``C_GenerateRandom``."""
        if isinstance(length, bool) or not isinstance(length, int) or \
                not 0 < length <= MAX_RANDOM:
            raise errors.CAValueError("invalid random length %r"
                                      % (length,))
        out = (p11.CK_BYTE * length)()
        p11.check(self._f().C_GenerateRandom(self.handle, out, length),
                  'C_GenerateRandom')
        return bytes(out)

    def close(self):
        """``C_CloseSession`` (idempotent)."""
        if self.closed:
            return
        self.closed = True
        if self.pid != os.getpid() or self.module.closed:
            return
        try:
            rv = self.module.functions().C_CloseSession(self.handle)
        except errors.TokenNotReady:
            return
        if rv not in (p11.CKR_OK, p11.CKR_SESSION_HANDLE_INVALID,
                      p11.CKR_SESSION_CLOSED):
            logger.debug("C_CloseSession: %s", p11.rv_name(rv))

    def __repr__(self):
        return 'Session(slot=%d, handle=%d)' % (self.slot_id, self.handle)


class SessionPool:
    """Thread-safe pool of logged-in sessions of one slot.

    Sessions are opened read-write (read-only when the token is write
    protected) and logged in on creation when the token requires a
    login; the PIN is fetched from *pin_provider* only for that call.
    A session whose operation failed with a session-fatal return value
    or an unexpected exception is closed instead of being returned.

    :param pin_provider: ``callable() -> bytes`` returning the PIN
    """

    def __init__(self, module, slot_id, pin_provider, size=DEFAULT_POOL_SIZE,
                 wait_timeout=POOL_WAIT_TIMEOUT):
        if isinstance(size, bool) or not isinstance(size, int) or \
                not 1 <= size <= MAX_POOL_SIZE:
            raise errors.CAValueError("invalid session pool size %r"
                                      % (size,))
        if not callable(pin_provider):
            raise errors.CAValueError("pin_provider must be callable")
        self.module = module
        self.slot_id = slot_id
        self.size = size
        self.wait_timeout = wait_timeout
        self._pin_provider = pin_provider
        self._idle = []
        self._count = 0
        self._cond = threading.Condition(threading.Lock())
        self._closed = False
        self._pid = os.getpid()
        self._read_only = False
        self._owner = None
        self._owner_lock = threading.Lock()

    @property
    def read_only(self):
        """True when the token only allows read-only sessions."""
        return self._read_only

    def _check_pid(self):
        if self._pid != os.getpid():
            raise errors.TokenNotReady("PKCS#11 session pool belongs to "
                                       "another process")

    def _open(self):
        try:
            session = self.module.open_session(self.slot_id,
                                               read_write=not
                                               self._read_only)
        except errors.PKCS11Error as e:
            if e.rv != p11.CKR_TOKEN_WRITE_PROTECTED:
                raise
            self._read_only = True
            session = self.module.open_session(self.slot_id,
                                               read_write=False)
        try:
            self._login(session)
        except BaseException:
            session.close()
            raise
        return session

    def _login(self, session):
        if not self.module.token_flags(self.slot_id) & \
                p11.CKF_LOGIN_REQUIRED:
            return
        if session.logged_in():
            return
        pin = self._pin_provider()
        try:
            session.login(pin)
        finally:
            del pin

    def _acquire(self):
        deadline = time.monotonic() + self.wait_timeout
        with self._cond:
            while True:
                self._check_pid()
                if self._closed:
                    raise errors.TokenNotReady("PKCS#11 session pool is "
                                               "closed")
                if self._idle:
                    return self._idle.pop()
                if self._count < self.size:
                    self._count += 1
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise errors.TokenNotReady("no free PKCS#11 session")
                self._cond.wait(remaining)
        try:
            return self._open()
        except BaseException:
            with self._cond:
                self._count -= 1
                self._cond.notify()
            raise

    def _release(self, session, discard):
        with self._cond:
            if discard or self._closed or session.closed:
                self._count -= 1
                close = True
            else:
                self._idle.append(session)
                close = False
            self._cond.notify()
        if close:
            session.close()

    @contextlib.contextmanager
    def session(self, read_write=False):
        """Check out a session for the ``with`` block.

        :raises TokenError: for *read_write* on a write-protected token
        """
        session = self._acquire()
        if read_write and self._read_only:
            self._release(session, False)
            raise errors.TokenError("the token is write protected")
        discard = True
        try:
            yield session
            discard = False
        except errors.CAError as e:
            discard = _must_discard(e)
            raise
        finally:
            self._release(session, discard)

    @contextlib.contextmanager
    def owner_session(self):
        """Check out the dedicated session that owns session objects.

        Session objects (``CKA_TOKEN=FALSE`` secrets) live as long as the
        session that created them. Creating them in this long-lived
        session, which is only replaced after a session-fatal error,
        keeps them valid while other pooled sessions come and go; the
        objects themselves are usable from every session of the process.
        Calls are serialised.
        """
        with self._owner_lock:
            self._check_pid()
            if self._closed:
                raise errors.TokenNotReady("PKCS#11 session pool is "
                                           "closed")
            if self._owner is None or self._owner.closed:
                self._owner = self._open()
            session = self._owner
            try:
                yield session
            except errors.CAError as e:
                if _must_discard(e):
                    self._owner = None
                    session.close()
                raise
            except BaseException:
                self._owner = None
                session.close()
                raise

    def check_login(self):
        """Open (or reuse) a session and make sure the user is logged in.

        :raises TokenLoginError: for a wrong PIN
        """
        with self.session() as session:
            self._login(session)

    def close(self):
        """Close every session."""
        with self._cond:
            self._closed = True
            idle, self._idle = self._idle, []
            self._count -= len(idle)
            self._cond.notify_all()
        with self._owner_lock:
            owner, self._owner = self._owner, None
        if self._pid != os.getpid():
            return
        for session in idle:
            session.close()
        if owner is not None:
            owner.close()


def _must_discard(exc):
    """True if a session that raised *exc* must not be reused."""
    if getattr(exc, 'discard_session', False):
        return True
    return p11.error_rv(exc) in p11.SESSION_FATAL_ERRORS
