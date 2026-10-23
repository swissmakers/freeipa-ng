using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.Realm;
using FreeIpaNg.Agent.Core.State;

namespace FreeIpaNg.Agent.Core.Accounts;

public enum AccountOpKind
{
    Forget,
    Unmap,
    Create,
    Adopt,
    Rename,
    Enable,
    SetFullName,
    Map,
    Disable,
    Delete,
    Conflict,
}

/// <summary>One account-sync step (design §13.8).</summary>
public sealed record AccountOp(AccountOpKind Kind, string UniqueId, string Uid)
{
    public string? Sid { get; init; }

    public string? Name { get; init; }

    public string? NewName { get; init; }

    public string? Principal { get; init; }

    public string? FullName { get; init; }

    public string? Reason { get; init; }

    public override string ToString() => $"{Kind} uid={Uid} name={NewName ?? Name}";
}

public sealed record AccountSyncInput
{
    public required IReadOnlyList<ProvisionedUser> Desired { get; init; }

    public required int GraceDays { get; init; }

    public required IReadOnlyList<LocalAccountInfo> LocalAccounts { get; init; }

    public required IReadOnlyList<LocalGroupInfo> LocalGroups { get; init; }

    public required IReadOnlyDictionary<string, ManagedAccount> Ledger { get; init; }

    public string? LapsAccountName { get; init; }

    public required DateTimeOffset Now { get; init; }
}

/// <summary>Pure planner: (desired, current, ledger) → operations (design §12.4, §13.8).</summary>
public static class AccountSyncPlanner
{
    public const int HardLimit = 5000;
    public const string ManagedCommentPrefix = "fng:managed:";

    public static IReadOnlyList<AccountOp> Plan(AccountSyncInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var ops = new List<AccountOp>();
        var bySid = input.LocalAccounts.ToDictionary(a => a.Sid, StringComparer.OrdinalIgnoreCase);
        var byName = input.LocalAccounts.ToDictionary(a => a.Name, StringComparer.OrdinalIgnoreCase);
        var groupNames = new HashSet<string>(input.LocalGroups.Select(g => g.Name), StringComparer.OrdinalIgnoreCase);
        var desired = input.Desired.Take(HardLimit).ToList();
        var desiredIds = new HashSet<string>(desired.Select(u => u.UniqueId), StringComparer.OrdinalIgnoreCase);
        var claimedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var u in desired.OrderBy(u => u.Uid, StringComparer.Ordinal))
        {
            input.Ledger.TryGetValue(u.UniqueId, out var entry);
            LocalAccountInfo? acct = null;
            if (entry is not null && !bySid.TryGetValue(entry.Sid, out acct))
            {
                ops.Add(new AccountOp(AccountOpKind.Forget, u.UniqueId, u.Uid) { Principal = entry.MappedPrincipal });
                entry = null;
            }

            if (u.Disabled)
            {
                if (entry is not null && acct is not null)
                {
                    PlanDeprovision(ops, input, u.UniqueId, u.Uid, entry, acct);
                }

                continue;
            }

            if (!LocalNameValidator.IsAcceptableUserName(u.LocalName, input.LapsAccountName))
            {
                ops.Add(Conflict(u, "invalid or reserved local name"));
                continue;
            }

            if (!claimedNames.Add(u.LocalName))
            {
                ops.Add(Conflict(u, "local name requested by two users"));
                continue;
            }

            if (entry is not null && acct is not null)
            {
                PlanExisting(ops, u, entry, acct, byName, groupNames);
                continue;
            }

            if (byName.TryGetValue(u.LocalName, out var existing))
            {
                if (string.Equals(existing.Comment, ManagedCommentPrefix + u.UniqueId, StringComparison.Ordinal))
                {
                    ops.Add(new AccountOp(AccountOpKind.Adopt, u.UniqueId, u.Uid) { Sid = existing.Sid, Name = existing.Name, Principal = u.Principal });
                    if (existing.Disabled)
                    {
                        ops.Add(new AccountOp(AccountOpKind.Enable, u.UniqueId, u.Uid) { Sid = existing.Sid, Name = existing.Name });
                    }

                    if (!string.Equals(existing.FullName ?? string.Empty, u.FullName ?? string.Empty, StringComparison.Ordinal))
                    {
                        ops.Add(new AccountOp(AccountOpKind.SetFullName, u.UniqueId, u.Uid) { Sid = existing.Sid, FullName = u.FullName });
                    }

                    ops.Add(new AccountOp(AccountOpKind.Map, u.UniqueId, u.Uid) { Sid = existing.Sid, Name = existing.Name, Principal = u.Principal });
                }
                else
                {
                    ops.Add(Conflict(u, "an unmanaged local account has this name"));
                }

                continue;
            }

            if (groupNames.Contains(u.LocalName))
            {
                ops.Add(Conflict(u, "a local group has this name"));
                continue;
            }

            ops.Add(new AccountOp(AccountOpKind.Create, u.UniqueId, u.Uid) { NewName = u.LocalName, FullName = u.FullName, Principal = u.Principal });
            ops.Add(new AccountOp(AccountOpKind.Map, u.UniqueId, u.Uid) { NewName = u.LocalName, Principal = u.Principal });
        }

        foreach (var entry in input.Ledger.Values.OrderBy(e => e.Uid, StringComparer.Ordinal))
        {
            if (desiredIds.Contains(entry.UniqueId))
            {
                continue;
            }

            if (!bySid.TryGetValue(entry.Sid, out var acct))
            {
                ops.Add(new AccountOp(AccountOpKind.Forget, entry.UniqueId, entry.Uid) { Principal = entry.MappedPrincipal });
                continue;
            }

            PlanDeprovision(ops, input, entry.UniqueId, entry.Uid, entry, acct);
        }

        return ops;
    }

    private static void PlanExisting(List<AccountOp> ops, ProvisionedUser u, ManagedAccount entry, LocalAccountInfo acct,
        Dictionary<string, LocalAccountInfo> byName, HashSet<string> groupNames)
    {
        var name = acct.Name;
        if (!string.Equals(acct.Name, u.LocalName, StringComparison.Ordinal))
        {
            var caseOnly = string.Equals(acct.Name, u.LocalName, StringComparison.OrdinalIgnoreCase);
            if (!caseOnly && (byName.ContainsKey(u.LocalName) || groupNames.Contains(u.LocalName)))
            {
                ops.Add(Conflict(u, "rename target is taken by an unmanaged account or group"));
            }
            else
            {
                if (entry.MappedPrincipal is not null)
                {
                    ops.Add(new AccountOp(AccountOpKind.Unmap, u.UniqueId, u.Uid) { Principal = entry.MappedPrincipal, Sid = acct.Sid });
                }

                ops.Add(new AccountOp(AccountOpKind.Rename, u.UniqueId, u.Uid) { Sid = acct.Sid, Name = acct.Name, NewName = u.LocalName });
                ops.Add(new AccountOp(AccountOpKind.Map, u.UniqueId, u.Uid) { Sid = acct.Sid, NewName = u.LocalName, Principal = u.Principal });
                name = u.LocalName;
            }
        }

        if (acct.Disabled || entry.Disabled)
        {
            ops.Add(new AccountOp(AccountOpKind.Enable, u.UniqueId, u.Uid) { Sid = acct.Sid, Name = name });
        }

        if (!string.Equals(acct.FullName ?? string.Empty, u.FullName ?? string.Empty, StringComparison.Ordinal))
        {
            ops.Add(new AccountOp(AccountOpKind.SetFullName, u.UniqueId, u.Uid) { Sid = acct.Sid, FullName = u.FullName });
        }

        var renamed = !string.Equals(name, acct.Name, StringComparison.Ordinal);
        if (!renamed && (!string.Equals(entry.MappedPrincipal, u.Principal, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(entry.MappedName, name, StringComparison.OrdinalIgnoreCase)))
        {
            if (entry.MappedPrincipal is not null && !string.Equals(entry.MappedPrincipal, u.Principal, StringComparison.OrdinalIgnoreCase))
            {
                ops.Add(new AccountOp(AccountOpKind.Unmap, u.UniqueId, u.Uid) { Principal = entry.MappedPrincipal, Sid = acct.Sid });
            }

            ops.Add(new AccountOp(AccountOpKind.Map, u.UniqueId, u.Uid) { Sid = acct.Sid, NewName = name, Principal = u.Principal });
        }
    }

    private static void PlanDeprovision(List<AccountOp> ops, AccountSyncInput input, string uniqueId, string uid, ManagedAccount entry, LocalAccountInfo acct)
    {
        if (entry.MappedPrincipal is not null)
        {
            ops.Add(new AccountOp(AccountOpKind.Unmap, uniqueId, uid) { Principal = entry.MappedPrincipal, Sid = acct.Sid });
        }

        if (!acct.Disabled || !entry.Disabled)
        {
            ops.Add(new AccountOp(AccountOpKind.Disable, uniqueId, uid) { Sid = acct.Sid, Name = acct.Name });
        }

        var disabledAt = entry.DisabledAt ?? input.Now;
        if (input.GraceDays > 0 && disabledAt.AddDays(input.GraceDays) <= input.Now)
        {
            ops.Add(new AccountOp(AccountOpKind.Delete, uniqueId, uid) { Sid = acct.Sid, Name = acct.Name });
        }
    }

    private static AccountOp Conflict(ProvisionedUser u, string reason)
        => new(AccountOpKind.Conflict, u.UniqueId, u.Uid) { NewName = u.LocalName, Reason = reason };
}

public sealed record SyncOutcome(IReadOnlyList<ApplyFailure> Failures, int Changes);

/// <summary>Executes account operations; one failure never aborts the others.</summary>
public sealed class AccountSyncExecutor
{
    private readonly ILocalAccounts _accounts;
    private readonly ILocalGroups _groups;
    private readonly IKsetup _ksetup;
    private readonly AgentEventWriter _events;
    private readonly IClock _clock;

    public AccountSyncExecutor(ILocalAccounts accounts, ILocalGroups groups, IKsetup ksetup, AgentEventWriter events, IClock clock)
    {
        _accounts = accounts;
        _groups = groups;
        _ksetup = ksetup;
        _events = events;
        _clock = clock;
    }

    public async Task<SyncOutcome> ExecuteAsync(IReadOnlyList<AccountOp> ops, AgentLedger ledger, IReadOnlyList<ProvisionedUser> desired,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ops);
        ArgumentNullException.ThrowIfNull(ledger);
        ArgumentNullException.ThrowIfNull(desired);
        var failures = new List<ApplyFailure>();
        var failedUsers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var users = desired.ToDictionary(u => u.UniqueId, StringComparer.OrdinalIgnoreCase);
        var changes = 0;
        foreach (var op in ops)
        {
            if (op.Kind != AccountOpKind.Conflict && failedUsers.Contains(op.UniqueId))
            {
                continue;
            }

            try
            {
                if (await ExecuteOneAsync(op, ledger, users, cancellationToken))
                {
                    changes++;
                }
            }
            catch (Exception ex) when (ex is ToolFailedException or InvalidOperationException or UnauthorizedAccessException
                or System.ComponentModel.Win32Exception or IOException)
            {
                failedUsers.Add(op.UniqueId);
                failures.Add(new ApplyFailure("acct|" + op.Uid, op.Uid, $"{op.Kind}: {ex.Message}"));
            }
        }

        foreach (var c in ops.Where(o => o.Kind == AccountOpKind.Conflict))
        {
            failures.Add(new ApplyFailure("acct|" + c.Uid, c.Uid, "conflict: " + c.Reason));
        }

        return new SyncOutcome(failures, changes);
    }

    private async Task<bool> ExecuteOneAsync(AccountOp op, AgentLedger ledger, Dictionary<string, ProvisionedUser> users, CancellationToken ct)
    {
        ledger.Accounts.TryGetValue(op.UniqueId, out var entry);
        switch (op.Kind)
        {
            case AccountOpKind.Forget:
                if (op.Principal is not null)
                {
                    await TryUnmapAsync(op.Principal, ct);
                }

                ledger.Accounts.Remove(op.UniqueId);
                return true;

            case AccountOpKind.Conflict:
                _events.Warn(EventIds.AccountNameConflict, $"local name conflict for uid={op.Uid} name={op.NewName}: {op.Reason}");
                return false;

            case AccountOpKind.Create:
            {
                var u = users[op.UniqueId];
                using var pw = PasswordGenerator.LocalAccountPassword();
                var sid = _accounts.Create(op.NewName!, u.FullName, AccountSyncPlanner.ManagedCommentPrefix + u.UniqueId, pw);
                ledger.Accounts[u.UniqueId] = new ManagedAccount
                {
                    UniqueId = u.UniqueId,
                    Uid = u.Uid,
                    LocalName = op.NewName!,
                    Sid = sid,
                    Principal = u.Principal,
                    CreatedByAgent = true,
                    FullName = u.FullName,
                };
                EnsureUsersMember(ledger, sid);
                _events.Info(EventIds.AccountCreated, $"local account created uid={u.Uid} name={op.NewName} sid={sid}");
                return true;
            }

            case AccountOpKind.Adopt:
            {
                var u = users[op.UniqueId];
                ledger.Accounts[u.UniqueId] = new ManagedAccount
                {
                    UniqueId = u.UniqueId,
                    Uid = u.Uid,
                    LocalName = op.Name!,
                    Sid = op.Sid!,
                    Principal = u.Principal,
                    CreatedByAgent = true,
                    FullName = u.FullName,
                };
                EnsureUsersMember(ledger, op.Sid!);
                return true;
            }

            case AccountOpKind.Rename:
                _accounts.Rename(op.Sid!, op.NewName!);
                if (entry is not null)
                {
                    entry.LocalName = op.NewName!;
                }

                return true;

            case AccountOpKind.Enable:
                _accounts.SetDisabled(op.Sid!, false);
                if (entry is not null)
                {
                    entry.Disabled = false;
                    entry.DisabledAt = null;
                }

                EnsureUsersMember(ledger, op.Sid!);
                return true;

            case AccountOpKind.SetFullName:
                _accounts.SetFullName(op.Sid!, op.FullName);
                if (entry is not null)
                {
                    entry.FullName = op.FullName;
                }

                return true;

            case AccountOpKind.Map:
            {
                var name = op.NewName ?? op.Name ?? entry?.LocalName ?? throw new InvalidOperationException("no local name to map");
                await _ksetup.MapUserAsync(op.Principal!, name, ct);
                entry ??= ledger.Accounts[op.UniqueId];
                entry.MappedPrincipal = op.Principal;
                entry.MappedName = name;
                entry.Principal = op.Principal;
                return true;
            }

            case AccountOpKind.Unmap:
                await TryUnmapAsync(op.Principal!, ct);
                if (entry is not null)
                {
                    entry.MappedPrincipal = null;
                    entry.MappedName = null;
                }

                return true;

            case AccountOpKind.Disable:
                _accounts.SetDisabled(op.Sid!, true);
                if (entry is not null)
                {
                    entry.Disabled = true;
                    entry.DisabledAt ??= _clock.UtcNow;
                }

                _events.Info(EventIds.AccountDisabled, $"local account disabled uid={op.Uid} name={op.Name}");
                return true;

            case AccountOpKind.Delete:
                _accounts.Delete(op.Sid!);
                ledger.Accounts.Remove(op.UniqueId);
                _events.Info(EventIds.AccountDeleted, $"local account deleted uid={op.Uid} name={op.Name} (profile kept)");
                return true;

            default:
                throw new InvalidOperationException($"unknown account op {op.Kind}");
        }
    }

    /// <summary>Adds the account to Users (545) by SID and records it, so deprovisioning removes it again.</summary>
    private void EnsureUsersMember(AgentLedger ledger, string sid)
    {
        if (_groups.GetMemberSids(WellKnownSids.Users).Contains(sid, StringComparer.OrdinalIgnoreCase))
        {
            return;
        }

        _groups.AddMember(WellKnownSids.Users, sid);
        if (!ledger.Groups.TryGetValue(GroupSyncPlanner.UsersKey, out var g))
        {
            g = new ManagedGroup { Key = GroupSyncPlanner.UsersKey, Sid = WellKnownSids.Users, Name = "Users" };
            ledger.Groups[GroupSyncPlanner.UsersKey] = g;
        }

        if (!g.AddedMembers.Contains(sid, StringComparer.OrdinalIgnoreCase))
        {
            g.AddedMembers.Add(sid);
        }
    }

    private async Task TryUnmapAsync(string principal, CancellationToken ct)
    {
        try
        {
            await _ksetup.UnmapUserAsync(principal, ct);
        }
        catch (ToolFailedException)
        {
            // Removing a mapping that is already gone is not an error [VERIFY T-15].
        }
    }
}
