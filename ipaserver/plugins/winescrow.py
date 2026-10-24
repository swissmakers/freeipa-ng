#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

import datetime
import json
import logging
import re

from ipalib import api, errors, output
from ipalib import Command, Flag, Str
from ipalib import _
from ipalib.plugable import Registry

from . import winbase
from . import wincrypto
from .winconfig import get_private_key, known_key_ids

__doc__ = _("""
Windows LAPS and BitLocker escrow

fng-agent rotates the password of a managed local administrator account
(LAPS) and escrows it, and escrows BitLocker recovery passwords.  Secrets
are stored as JWE envelopes encrypted to the realm escrow key.  In the
default "server" escrow mode the server decrypts them for callers allowed
to read them (Windows LAPS Readers, Windows BitLocker Recovery Readers); in
"offline" mode only envelopes are returned and the holder of the offline
private key decrypts them (ipa winlaps-show --private-key-file).

Every reveal is recorded in the escrow audit trail of the host and logged.
After a LAPS reveal the password is rotated after the configured delay.

EXAMPLES:

 Show the LAPS password of a host:
   ipa winlaps-show ws042.example.com --reason="ticket 4711"

 Request an immediate LAPS rotation:
   ipa winlaps-rotate ws042.example.com

 Show a BitLocker recovery password by key ID prefix:
   ipa winbitlocker-show ws042.example.com --key-id=4E1F2A3B
""")

logger = logging.getLogger(__name__)

register = Registry()

topic = 'windows'

LAPS_MAX_VALUES = 4
BITLOCKER_MAX_VALUES = 64
AUDIT_MAX_RECORDS = 100
ENVELOPE_MAX_SKEW = datetime.timedelta(hours=24)
REASON_MAX = 256

_KEY_ID_RE = re.compile(r'^[0-9A-Fa-f-]{8,36}$')


def _audit_logger_line(event, host, by, ident, reason):
    logger.info('FNG-AUDIT event=%s host=%s by=%s %s reason=%s', event, host,
                by, ident, json.dumps(reason or ''))


# ---------------------------------------------------------------------------
# Helpers shared with wincheckin (intake) and winhost (existence)
# ---------------------------------------------------------------------------

def escrow_present(dn):
    """True if the host entry *dn* has LAPS or BitLocker envelopes.

    Uses the privileged connection, because most callers cannot read the
    envelopes.
    """
    with winbase.privileged_ldap() as client:
        try:
            client.find_entries('(|(fngwinlapsblob=*)(fngwinbitlockerblob=*))',
                                [''], dn, client.SCOPE_BASE)
        except errors.NotFound:
            return False
    return True


def parse_stored(values, typ):
    """Return ``[(envelope, header)]`` for valid stored envelopes."""
    out = []
    for value in values or ():
        value = str(value)
        try:
            header = wincrypto.envelope_header(value)
        except wincrypto.CryptoError:
            logger.warning('ignoring a malformed stored %s envelope', typ)
            continue
        if header['fng']['typ'] == typ:
            out.append((value, header))
    return out


def _check_context(header, typ, fqdn, huid, kids, now):
    fng = header['fng']
    if fng['typ'] != typ:
        raise ValueError('envelope type must be %s' % typ)
    if fng['host'].lower() != fqdn.lower() or fng['huid'] != huid:
        raise ValueError('envelope is not bound to this host')
    if header['kid'] not in kids:
        raise ValueError('envelope uses an unknown escrow key')
    ts = wincrypto.parse_rfc3339(fng['ts'])
    if abs(ts - now) > ENVELOPE_MAX_SKEW:
        raise ValueError('envelope timestamp is more than 24 hours off')


def intake_laps(priv, host_conn, dn, fqdn, huid, envelope, stored, now):
    """Validate and store a LAPS envelope as the host (design 10.3).

    *stored* are the current values read through *priv*.  Returns the
    maximum stored ``seq`` after intake.
    """
    existing = parse_stored(stored, 'laps')
    max_seq = max([h['fng']['seq'] for _e, h in existing] or [0])
    if not envelope:
        return max_seq
    kids = known_key_ids(priv, wincrypto.KEY_PURPOSE_ESCROW)
    try:
        header = wincrypto.envelope_header(envelope)
        _check_context(header, 'laps', fqdn, huid, kids, now)
    except (wincrypto.CryptoError, ValueError) as e:
        raise errors.ValidationError(name='laps_envelope', error=str(e))
    seq = header['fng']['seq']
    if seq <= max_seq:
        if any(h['fng']['seq'] == seq and e == envelope
               for e, h in existing):
            return max_seq
        raise errors.ValidationError(
            name='laps_envelope',
            error=_('seq must be greater than the stored maximum %d') %
            max_seq)
    values = existing + [(envelope, header)]
    values.sort(key=lambda v: v[1]['fng']['seq'], reverse=True)
    values = values[:LAPS_MAX_VALUES]
    winbase.replace(host_conn, dn, {'fngWinLapsBlob': [v[0] for v in values]})
    logger.info('winescrow: stored LAPS envelope seq=%d kid=%s for %s', seq,
                header['kid'], fqdn)
    return seq


def intake_bitlocker(priv, host_conn, dn, fqdn, huid, envelopes, stored,
                     now):
    """Validate and store BitLocker envelopes as the host (design 10.4).

    Returns ``(escrowed, warnings)``; *escrowed* lists the stored
    protectors (volume, protector_id, kid, ts).
    """
    warnings = []
    current = {}
    for value, header in parse_stored(stored, 'bitlocker'):
        current[header['fng']['pid']] = (value, header)
    changed = False
    if envelopes:
        kids = known_key_ids(priv, wincrypto.KEY_PURPOSE_ESCROW)
        for envelope in envelopes:
            try:
                header = wincrypto.envelope_header(envelope)
                _check_context(header, 'bitlocker', fqdn, huid, kids, now)
            except (wincrypto.CryptoError, ValueError) as e:
                raise errors.ValidationError(name='bitlocker_envelopes',
                                             error=str(e))
            pid = header['fng']['pid']
            if current.get(pid, (None,))[0] != envelope:
                current[pid] = (envelope, header)
                changed = True
                logger.info('winescrow: stored BitLocker envelope pid=%s '
                            'kid=%s for %s', pid[1:9], header['kid'], fqdn)
    values = sorted(current.values(), key=lambda v: v[1]['fng']['ts'],
                    reverse=True)
    if len(values) > BITLOCKER_MAX_VALUES:
        dropped = values[BITLOCKER_MAX_VALUES:]
        values = values[:BITLOCKER_MAX_VALUES]
        changed = True
        warnings.append('dropped %d old BitLocker envelopes (limit %d)' % (
            len(dropped), BITLOCKER_MAX_VALUES))
    if changed:
        winbase.replace(host_conn, dn, {
            'fngWinBitLockerBlob': [v[0] for v in values]})
    escrowed = [{'volume': h['fng']['vol'], 'drive': h['fng'].get('drive'),
                 'protector_id': h['fng']['pid'], 'kid': h['kid'],
                 'ts': h['fng']['ts']} for _v, h in values]
    escrowed.sort(key=lambda e: e['protector_id'])
    return escrowed, warnings


def _audit_prune(existing, new_value):
    """Values of *existing* to delete so that, with *new_value*, at most
    AUDIT_MAX_RECORDS records remain (oldest ``ts`` first; unparsable
    values go first)."""
    records = []
    for value in existing:
        if value == new_value:
            continue
        try:
            ts = json.loads(value).get('ts', '')
        except (ValueError, AttributeError):
            ts = ''
        records.append((str(ts), value))
    records.sort(key=lambda r: r[0])
    excess = len(records) + 1 - AUDIT_MAX_RECORDS
    return [value for _ts, value in records[:max(excess, 0)]]


def append_audit(priv, dn, record, existing=None):
    """Append an audit record as fng-winenroll; keep the newest 100.

    The record is added with MOD_ADD and old records are pruned with
    MOD_DELETE of their exact values.  Unlike a MOD_REPLACE of the whole
    list, concurrent reveals (on this or on another replica) can never drop
    each other's records.  An identical record (same second, caller, event
    and detail) is stored once.
    """
    value = wincrypto.canonical_json(record).decode('utf-8')
    for _attempt in range(3):
        if existing is None:
            entry = priv.get_entry(dn, ['fngwinescrowaudit'])
            existing = [str(v) for v in entry.get('fngwinescrowaudit', [])]
        if value in existing:
            return
        modlist = [(winbase.MOD_ADD, 'fngWinEscrowAudit', [value])]
        pruned = _audit_prune(existing, value)
        if pruned:
            modlist.append((winbase.MOD_DELETE, 'fngWinEscrowAudit', pruned))
        try:
            winbase.modify(priv, dn, modlist)
            return
        except errors.DuplicateEntry:
            # the identical record was stored concurrently
            return
        except errors.MidairCollision:
            # a pruned value was removed concurrently: read again
            existing = None
    raise errors.ExecutionError(message=_(
        'the escrow audit record could not be written'))


def _audit_record(event, reason, detail):
    return {
        'ts': wincrypto.rfc3339(wincrypto.utcnow()),
        'event': event,
        'by': str(winbase.caller_principal() or 'unknown'),
        'server': api.env.host,
        'reason': (reason or '')[:REASON_MAX],
        'detail': detail,
    }


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

class _EscrowCommand(Command):
    has_output = (
        output.Output('result', dict, _('Escrowed secret')),
    )

    def _host(self, ldap, host, attrs):
        try:
            entry = ldap.get_entry(winbase.host_dn(host),
                                   ['objectclass', 'fqdn', 'ipauniqueid'] +
                                   attrs)
        except errors.NotFound:
            raise errors.NotFound(reason=_('%s: Windows host not found') %
                                  host)
        if winbase.OC_WINDOWS_HOST not in {
                oc.lower() for oc in entry.get('objectclass', [])}:
            raise errors.NotFound(reason=_('%s: Windows host not found') %
                                  host)
        return entry

    def _authorize(self, caller_values, priv_values, what):
        """The caller's own read is the authorization (design 10.5)."""
        if not caller_values:
            if priv_values:
                raise errors.ACIError(info=_(
                    'insufficient access to read the %s of this host') %
                    what)
            raise errors.NotFound(reason=_('no %s is escrowed for this '
                                           'host') % what)


def _host_arg():
    return Str('host',
               cli_name='hostname',
               label=_('Host name'),
               normalizer=lambda value: value.lower())


def _reason_option():
    return Str('reason?',
               label=_('Reason'),
               doc=_('Reason recorded in the escrow audit trail'),
               maxlength=REASON_MAX)


@register()
class winlaps_show(_EscrowCommand):
    __doc__ = _('Reveal the LAPS password of a Windows host.')

    takes_args = (_host_arg(),)
    takes_options = (
        Flag('all',
             cli_name='all',
             doc=_('Also return the history of escrowed passwords'),
             exclude='webui',
        ),
        _reason_option(),
        Flag('envelope',
             label=_('Envelope'),
             doc=_('Return the encrypted envelope instead of the password '
                   '(always the case in offline escrow mode)'),
        ),
    )
    has_output_params = (
        Str('account', label=_('Account')),
        Str('password', label=_('Password')),
        Str('seq', label=_('Sequence')),
        Str('escrowed_at', label=_('Escrowed at')),
        Flag('applied', label=_('Applied')),
        Str('envelope', label=_('Envelope')),
        Str('history', label=_('History')),
    )

    def execute(self, host, **options):
        ldap = self.api.Backend.ldap2
        entry = self._host(ldap, host, ['fngwinlapsblob'])
        fqdn = str(entry.single_value['fqdn'])
        huid = str(entry.single_value['ipauniqueid'])
        caller_values = [str(v) for v in entry.get('fngwinlapsblob', [])]
        cfg = winbase.load_config(ldap)
        with winbase.privileged_ldap() as priv:
            pentry = priv.get_entry(entry.dn, [
                'fngwinlapsblob', 'fngwinlapsappliedseq',
                'fngwinlapsrotaterequested', 'fngwinlapslastrotation',
                'fngwinescrowaudit'])
            priv_values = [str(v) for v in pentry.get('fngwinlapsblob', [])]
            self._authorize(caller_values, priv_values, _('LAPS password'))
            applied_seq = winbase.as_int(
                winbase.single(pentry, 'fngwinlapsappliedseq'), 0)
            envs = parse_stored(caller_values, 'laps')
            envs = [(e, h) for e, h in envs
                    if h['fng']['host'].lower() == fqdn.lower() and
                    h['fng']['huid'] == huid]
            if not envs:
                raise errors.NotFound(reason=_('no valid LAPS envelope is '
                                               'escrowed for this host'))
            envs.sort(key=lambda v: v[1]['fng']['seq'], reverse=True)
            current = next((v for v in envs
                            if v[1]['fng']['seq'] <= applied_seq), None)
            selected = envs if options.get('all') else [current or envs[0]]
            want_envelope = (options.get('envelope') or
                             cfg['fngwinescrowmode'] == 'offline')
            items = []
            keys = {}
            for env, header in selected:
                fng = header['fng']
                item = {'account': fng['acct'], 'seq': fng['seq'],
                        'escrowed_at': fng['ts'],
                        'applied': fng['seq'] <= applied_seq}
                if want_envelope:
                    item['envelope'] = env
                else:
                    kid = header['kid']
                    if kid not in keys:
                        try:
                            keys[kid] = get_private_key(
                                priv, kid, wincrypto.KEY_PURPOSE_ESCROW)
                        except (errors.NotFound, wincrypto.CryptoError):
                            keys[kid] = None
                    if keys[kid] is None:
                        item['envelope'] = env
                    else:
                        try:
                            _h, plain = wincrypto.decrypt_envelope(keys[kid],
                                                                   env)
                        except wincrypto.CryptoError as e:
                            logger.error('winescrow: LAPS envelope seq=%d of '
                                         '%s does not decrypt: %s',
                                         fng['seq'], fqdn, e)
                            raise errors.ExecutionError(message=_(
                                'the escrowed LAPS envelope cannot be '
                                'decrypted'))
                        item['password'] = plain['password']
                items.append(item)
            event = ('envelope-export'
                     if all('password' not in i for i in items)
                     else 'laps-reveal')
            reason = options.get('reason')
            # design 10.6: "detail": {"seq": <int>, "acct": ...}; seq is
            # the envelope returned as the result.  --all also discloses
            # the history, recorded as "history_seq".
            detail = {'seq': items[0]['seq'], 'acct': items[0]['account']}
            if len(items) > 1:
                detail['history_seq'] = [i['seq'] for i in items]
            append_audit(priv, entry.dn, _audit_record(event, reason, detail),
                         [str(v) for v in pentry.get('fngwinescrowaudit',
                                                     [])])
            _audit_logger_line(event, fqdn, winbase.caller_principal(),
                               'seq=%s' % ','.join(str(i['seq'])
                                                   for i in items), reason)
            hours = cfg['fngwinlapspostrevealrotation']
            if event == 'laps-reveal' and hours > 0:
                due = wincrypto.utcnow() + datetime.timedelta(hours=hours)
                pending = winbase.single(pentry, 'fngwinlapsrotaterequested')
                last = winbase.single(pentry, 'fngwinlapslastrotation')
                if pending is not None:
                    pending = wincrypto.to_naive_utc(pending)
                if last is not None:
                    last = wincrypto.to_naive_utc(last)
                earlier_pending = (pending is not None and pending <= due and
                                   (last is None or pending > last))
                if not earlier_pending:
                    winbase.replace(priv, entry.dn,
                                    {'fngWinLapsRotateRequested': [due]})
        result = dict(items[0])
        if options.get('all'):
            result['history'] = items
        result['host'] = fqdn
        return dict(result=result)


@register()
class winlaps_rotate(_EscrowCommand):
    __doc__ = _('Request a LAPS password rotation on a Windows host.')

    takes_args = (_host_arg(),)
    takes_options = (_reason_option(),)
    has_output_params = (
        Str('rotate_requested_at', label=_('Rotation requested at')),
    )

    def execute(self, host, **options):
        ldap = self.api.Backend.ldap2
        entry = self._host(ldap, host, [])
        now = wincrypto.utcnow()
        winbase.replace(ldap, entry.dn, {'fngWinLapsRotateRequested': [now]})
        fqdn = str(entry.single_value['fqdn'])
        with winbase.privileged_ldap() as priv:
            append_audit(priv, entry.dn, _audit_record(
                'laps-rotate-request', options.get('reason'), {}))
        _audit_logger_line('laps-rotate-request', fqdn,
                           winbase.caller_principal(), '',
                           options.get('reason'))
        return dict(result={'host': fqdn,
                            'rotate_requested_at': wincrypto.rfc3339(now)})


@register()
class winbitlocker_show(_EscrowCommand):
    __doc__ = _('Reveal BitLocker recovery passwords of a Windows host.')

    takes_args = (_host_arg(),)
    takes_options = (
        Str('key_id?',
            label=_('Key ID'),
            doc=_('Prefix of the protector ID (at least 8 hex digits)'),
        ),
        Str('volume?',
            label=_('Volume'),
            doc=_('Volume GUID'),
        ),
        _reason_option(),
        Flag('envelope',
             label=_('Envelope'),
             doc=_('Return the encrypted envelopes instead of the recovery '
                   'passwords (always the case in offline escrow mode)'),
        ),
    )
    has_output_params = (
        Str('keys', label=_('Recovery keys')),
    )

    def execute(self, host, **options):
        key_id = options.get('key_id')
        if key_id is not None:
            if not _KEY_ID_RE.match(key_id) or len(
                    key_id.replace('-', '')) < 8:
                raise errors.ValidationError(
                    name='key_id', error=_('use at least 8 hex digits of '
                                           'the protector ID'))
            key_id = key_id.upper().strip('{}')
        volume = options.get('volume')
        ldap = self.api.Backend.ldap2
        entry = self._host(ldap, host, ['fngwinbitlockerblob'])
        fqdn = str(entry.single_value['fqdn'])
        huid = str(entry.single_value['ipauniqueid'])
        caller_values = [str(v) for v in entry.get('fngwinbitlockerblob',
                                                   [])]
        cfg = winbase.load_config(ldap)
        with winbase.privileged_ldap() as priv:
            pentry = priv.get_entry(entry.dn, ['fngwinbitlockerblob',
                                               'fngwinescrowaudit'])
            priv_values = [str(v) for v in pentry.get('fngwinbitlockerblob',
                                                      [])]
            self._authorize(caller_values, priv_values,
                            _('BitLocker recovery password'))
            selected = []
            for env, header in parse_stored(caller_values, 'bitlocker'):
                fng = header['fng']
                if (fng['host'].lower() != fqdn.lower() or
                        fng['huid'] != huid):
                    continue
                pid = fng['pid'].strip('{}')
                if key_id and not pid.startswith(key_id):
                    continue
                if volume and fng['vol'].lower().strip('{}') != \
                        volume.lower().strip('{}'):
                    continue
                selected.append((env, header))
            if not selected:
                raise errors.NotFound(reason=_('no matching BitLocker '
                                               'recovery password'))
            want_envelope = (options.get('envelope') or
                             cfg['fngwinescrowmode'] == 'offline')
            keys_out, cache = [], {}
            for env, header in sorted(selected,
                                      key=lambda v: v[1]['fng']['pid']):
                fng = header['fng']
                item = {'volume': fng['vol'], 'drive': fng.get('drive'),
                        'protector_id': fng['pid'],
                        'escrowed_at': fng['ts']}
                if want_envelope:
                    item['envelope'] = env
                else:
                    kid = header['kid']
                    if kid not in cache:
                        try:
                            cache[kid] = get_private_key(
                                priv, kid, wincrypto.KEY_PURPOSE_ESCROW)
                        except (errors.NotFound, wincrypto.CryptoError):
                            cache[kid] = None
                    if cache[kid] is None:
                        item['envelope'] = env
                    else:
                        try:
                            _h, plain = wincrypto.decrypt_envelope(
                                cache[kid], env)
                        except wincrypto.CryptoError as e:
                            logger.error('winescrow: BitLocker envelope '
                                         'pid=%s of %s does not decrypt: %s',
                                         fng['pid'][1:9], fqdn, e)
                            raise errors.ExecutionError(message=_(
                                'an escrowed BitLocker envelope cannot be '
                                'decrypted'))
                        item['recovery_password'] = plain['recovery_password']
                keys_out.append(item)
            event = ('envelope-export'
                     if all('recovery_password' not in k for k in keys_out)
                     else 'bitlocker-reveal')
            prefixes = [k['protector_id'][1:9] for k in keys_out]
            reason = options.get('reason')
            append_audit(priv, entry.dn, _audit_record(
                event, reason, {'pid': prefixes}),
                [str(v) for v in pentry.get('fngwinescrowaudit', [])])
        _audit_logger_line(event, fqdn, winbase.caller_principal(),
                           'pid=%s' % ','.join(prefixes), reason)
        return dict(result={'host': fqdn, 'keys': keys_out})
