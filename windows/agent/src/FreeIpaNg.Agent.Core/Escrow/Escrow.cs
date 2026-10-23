using System.Globalization;
using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Crypto;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.State;

namespace FreeIpaNg.Agent.Core.Escrow;

/// <summary>
/// Windows-LAPS-like two-phase rotation (design §10.3): generate and persist (DPAPI) → escrow the JWE in a
/// check-in → on the server's ack (<c>max_seq ≥ seq</c>) set the password locally → report <c>applied_seq</c>.
/// </summary>
public sealed class LapsManager
{
    public const string LapsComment = "fng:laps";

    /// <summary>Pending envelopes older than this are regenerated (the server accepts <c>|ts − now| ≤ 24 h</c>).</summary>
    public static readonly TimeSpan PendingMaxAge = TimeSpan.FromHours(20);

    private readonly ISecretProtector _protector;
    private readonly ILocalAccounts _accounts;
    private readonly ILocalGroups _groups;
    private readonly IClock _clock;
    private readonly AgentEventWriter _events;

    public LapsManager(ISecretProtector protector, ILocalAccounts accounts, ILocalGroups groups, IClock clock, AgentEventWriter events)
    {
        _protector = protector;
        _accounts = accounts;
        _groups = groups;
        _clock = clock;
        _events = events;
    }

    /// <summary>
    /// The envelope to send in the next check-in: the unacknowledged pending one, or a new one when a rotation
    /// is due. Returns <c>null</c> when nothing is to be escrowed.
    /// </summary>
    public string? PrepareEnvelope(AgentState state, LapsDirective? directive, AgentLedger ledger, bool forced)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(ledger);
        var laps = state.Laps;
        if (laps.Pending is { Acked: false } p)
        {
            if (_clock.UtcNow - p.Ts <= PendingMaxAge)
            {
                return p.Envelope;
            }

            // Too old for the server's ts window: replace it (the next seq is used).
            laps.Pending = null;
        }

        if (laps.Pending is not null || directive is null || !directive.Enabled || !IsDue(state, directive, forced || laps.RotateRequested))
        {
            return null;
        }

        if (directive.EscrowKey is null || directive.EscrowKid is null || state.Identity?.HostUniqueId is null)
        {
            _events.Warn(EventIds.LapsEscrowFailed, "LAPS rotation due but escrow key or host id is unknown");
            return null;
        }

        var account = EnsureAccount(directive, ledger);
        var seq = Math.Max(laps.Seq, directive.MaxSeq) + 1;
        var ts = _clock.UtcNow;
        using var password = PasswordGenerator.LapsPassword();
        var header = EscrowHeaders.Laps(state.Identity.Fqdn, state.Identity.HostUniqueId, ts, account.Name, seq);
        var envelope = JweEncryptor.Encrypt(EcPublicJwk.Parse(directive.EscrowKey), directive.EscrowKid, header,
            new JsonObject { ["acct"] = account.Name, ["password"] = password.Reveal() });
        laps.Seq = seq;
        laps.Pending = new LapsPending
        {
            Seq = seq,
            Password = _protector.ProtectToBase64(password),
            Envelope = envelope,
            Account = account.Name,
            Kid = directive.EscrowKid,
            Ts = ts,
        };
        laps.RotateRequested = false;
        _events.Info(EventIds.LapsRotationRequested, $"LAPS rotation started seq={seq} account={account.Name}");
        return envelope;
    }

    public bool IsDue(AgentState state, LapsDirective directive, bool forced)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(directive);
        var laps = state.Laps;
        if (forced || laps.AppliedSeq == 0 || laps.AppliedAt is null)
        {
            return true;
        }

        if (_clock.UtcNow >= laps.AppliedAt.Value.AddDays(directive.MaxAgeDays))
        {
            return true;
        }

        // rotate_now is honoured only once the server has seen our latest applied seq (avoids double rotation).
        return directive.RotateNow && directive.AppliedSeq >= laps.AppliedSeq;
    }

    /// <summary>Processes the check-in response: on ack, sets the password locally and wipes the pending secret.</summary>
    public bool ProcessAck(AgentState state, LapsDirective? directive, AgentLedger ledger)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(ledger);
        var p = state.Laps.Pending;
        if (p is null || directive is null)
        {
            return false;
        }

        if (!p.Acked && directive.MaxSeq >= p.Seq)
        {
            p.Acked = true;
        }

        if (!p.Acked)
        {
            return false;
        }

        try
        {
            var account = ResolveAccount(p.Account, directive, ledger);
            using var pw = _protector.UnprotectFromBase64(p.Password);
            _accounts.SetPassword(account.Sid, pw);
            state.Laps.AppliedSeq = p.Seq;
            state.Laps.AppliedAt = _clock.UtcNow;
            state.Laps.Account = p.Account;
            state.Laps.Pending = null;
            _events.Info(EventIds.LapsRotated, $"LAPS password rotated seq={p.Seq} account={p.Account}");
            return true;
        }
        catch (Exception ex) when (ex is InvalidOperationException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            // The previous applied password stays revealable; retry next cycle (§10.3 step 6).
            p.ApplyAttempts++;
            _events.Warn(EventIds.LapsEscrowFailed, $"LAPS local password set failed seq={p.Seq}: {ex.GetType().Name}");
            return false;
        }
    }

    /// <summary>The server rejected the envelope: drop it so that a fresh one is generated.</summary>
    public void DropPending(AgentState state, string reason)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (state.Laps.Pending is { Acked: false } p)
        {
            _events.Warn(EventIds.LapsEscrowFailed, $"LAPS envelope seq={p.Seq} rejected: {reason}");
            state.Laps.Pending = null;
        }
    }

    private LocalAccountInfo ResolveAccount(string name, LapsDirective directive, AgentLedger ledger)
    {
        var acct = _accounts.FindByName(name);
        if (acct is not null)
        {
            return acct;
        }

        return EnsureAccount(directive, ledger);
    }

    /// <summary>RID-500 when no account is configured; otherwise the named account (created with <c>fng:laps</c>, in Administrators, enabled).</summary>
    public LocalAccountInfo EnsureAccount(LapsDirective directive, AgentLedger ledger)
    {
        ArgumentNullException.ThrowIfNull(directive);
        ArgumentNullException.ThrowIfNull(ledger);
        if (string.IsNullOrEmpty(directive.Account))
        {
            return _accounts.GetBuiltinAdministrator();
        }

        var acct = _accounts.FindByName(directive.Account);
        if (acct is null)
        {
            if (!Accounts.LocalNameValidator.IsValidUserName(directive.Account))
            {
                throw new InvalidOperationException("invalid LAPS account name");
            }

            using var initial = PasswordGenerator.LapsPassword();
            var sid = _accounts.Create(directive.Account, "FreeIPA-ng LAPS", LapsComment, initial);
            ledger.CreatedLapsAccountSid = sid;
            acct = _accounts.FindBySid(sid) ?? throw new InvalidOperationException("LAPS account vanished");
        }
        else if (!string.Equals(acct.Comment, LapsComment, StringComparison.Ordinal) && acct.Comment?.StartsWith("fng:managed:", StringComparison.Ordinal) == true)
        {
            throw new InvalidOperationException("the LAPS account name belongs to a provisioned realm user");
        }

        if (acct.Disabled)
        {
            _accounts.SetDisabled(acct.Sid, false);
        }

        if (!_groups.GetMemberSids(WellKnownSids.Administrators).Contains(acct.Sid, StringComparer.OrdinalIgnoreCase))
        {
            _groups.AddMember(WellKnownSids.Administrators, acct.Sid);
        }

        return acct;
    }
}

/// <summary>BitLocker recovery-password escrow (design §10.4). The agent never creates, removes or rotates protectors.</summary>
public sealed class BitLockerEscrow
{
    public const int MaxEnvelopes = 64;

    private readonly IBitLocker _bitlocker;
    private readonly IClock _clock;
    private readonly AgentEventWriter _events;

    public BitLockerEscrow(IBitLocker bitlocker, IClock clock, AgentEventWriter events)
    {
        _bitlocker = bitlocker;
        _clock = clock;
        _events = events;
    }

    /// <summary>Envelopes for every numerical-password protector not yet escrowed under the current kid.</summary>
    public IReadOnlyList<(string ProtectorId, string Envelope)> PrepareEnvelopes(AgentState state, BitLockerDirective? directive)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (directive is null || !directive.Escrow || directive.EscrowKey is null || directive.EscrowKid is null
            || state.Identity?.HostUniqueId is null)
        {
            return [];
        }

        var result = new List<(string, string)>();
        IReadOnlyList<BitLockerProtector> protectors;
        try
        {
            protectors = _bitlocker.GetNumericalPasswordProtectors();
        }
        catch (Exception ex) when (ex is InvalidOperationException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            _events.Warn(EventIds.BitLockerEscrowFailed, "BitLocker protectors could not be enumerated: " + ex.GetType().Name);
            return [];
        }

        try
        {
            var key = EcPublicJwk.Parse(directive.EscrowKey);
            foreach (var p in protectors)
            {
                var pid = NormalizeProtectorId(p.ProtectorId);
                if (directive.Escrowed.Any(e => string.Equals(NormalizeProtectorId(e.ProtectorId), pid, StringComparison.Ordinal)
                    && string.Equals(e.Kid, directive.EscrowKid, StringComparison.Ordinal)))
                {
                    continue;
                }

                if (result.Count >= MaxEnvelopes)
                {
                    break;
                }

                var header = EscrowHeaders.BitLocker(state.Identity.Fqdn, state.Identity.HostUniqueId, _clock.UtcNow,
                    NormalizeVolume(p.VolumeId), p.DriveLetter, pid);
                var envelope = JweEncryptor.Encrypt(key, directive.EscrowKid, header,
                    new JsonObject { ["pid"] = pid, ["recovery_password"] = p.RecoveryPassword.Reveal() });
                result.Add((pid, envelope));
            }
        }
        finally
        {
            foreach (var p in protectors)
            {
                p.RecoveryPassword.Dispose();
            }
        }

        return result;
    }

    /// <summary>Emits 1600 for protectors the server now lists as escrowed under the current kid.</summary>
    public void Confirm(IReadOnlyList<string> sentProtectorIds, BitLockerDirective? directive)
    {
        ArgumentNullException.ThrowIfNull(sentProtectorIds);
        if (directive is null)
        {
            return;
        }

        foreach (var pid in sentProtectorIds)
        {
            var ok = directive.Escrowed.Any(e => string.Equals(NormalizeProtectorId(e.ProtectorId), pid, StringComparison.Ordinal)
                && string.Equals(e.Kid, directive.EscrowKid, StringComparison.Ordinal));
            if (ok)
            {
                _events.Info(EventIds.BitLockerEscrowed, $"BitLocker recovery password escrowed protector={ProtectorPrefix(pid)}");
            }
            else
            {
                _events.Warn(EventIds.BitLockerEscrowFailed, $"BitLocker escrow not confirmed protector={ProtectorPrefix(pid)}");
            }
        }
    }

    /// <summary><c>{GUID}</c> uppercase.</summary>
    public static string NormalizeProtectorId(string id)
    {
        ArgumentNullException.ThrowIfNull(id);
        var g = Guid.Parse(id.Trim().Trim('{', '}'));
        return "{" + g.ToString("D", CultureInfo.InvariantCulture).ToUpperInvariant() + "}";
    }

    /// <summary>Extracts the volume GUID from <c>\\?\Volume{GUID}\</c>, or returns the input.</summary>
    public static string NormalizeVolume(string volume)
    {
        ArgumentNullException.ThrowIfNull(volume);
        var start = volume.IndexOf('{', StringComparison.Ordinal);
        var end = volume.IndexOf('}', StringComparison.Ordinal);
        if (start >= 0 && end > start && Guid.TryParse(volume.AsSpan(start + 1, end - start - 1), out var g))
        {
            return "{" + g.ToString("D", CultureInfo.InvariantCulture).ToUpperInvariant() + "}";
        }

        return volume;
    }

    /// <summary>The first 8 hex digits, the only part of a protector id that appears in logs.</summary>
    public static string ProtectorPrefix(string pid)
    {
        ArgumentNullException.ThrowIfNull(pid);
        var s = pid.Trim('{', '}');
        return s.Length >= 8 ? s[..8] : s;
    }
}
