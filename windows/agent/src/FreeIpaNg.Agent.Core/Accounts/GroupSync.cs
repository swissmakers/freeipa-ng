using System.Globalization;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.State;

namespace FreeIpaNg.Agent.Core.Accounts;

public enum GroupOpKind
{
    CreateGroup,
    AddMember,
    RemoveMember,
    DeleteGroup,
    Conflict,
}

public sealed record GroupOp(GroupOpKind Kind, string Key)
{
    public string? GroupSid { get; init; }

    public string? GroupName { get; init; }

    public string? MemberSid { get; init; }

    public string? Reason { get; init; }

    public override string ToString() => $"{Kind} {Key} {MemberSid}";
}

/// <summary>A merged group target (several maps may target the same group, §12.3).</summary>
public sealed record GroupTarget(string Key, string? Sid, string? Name, bool Authoritative, IReadOnlySet<string> MemberSids, IReadOnlyList<string> Maps);

public sealed record GroupSyncInput
{
    public required IReadOnlyList<LocalGroupDirective> Directives { get; init; }

    /// <summary>Managed, enabled accounts: uid → SID.</summary>
    public required IReadOnlyDictionary<string, string> EnabledUidToSid { get; init; }

    public required IReadOnlyList<LocalGroupInfo> LocalGroups { get; init; }

    public required IReadOnlyDictionary<string, ManagedGroup> Ledger { get; init; }

    /// <summary>Current members by group SID.</summary>
    public required Func<string, IReadOnlyList<string>> GetMembers { get; init; }

    public string? Rid500Sid { get; init; }

    public string? LapsAccountSid { get; init; }
}

/// <summary>Pure planner for local group membership (design §12.3, §13.8).</summary>
public static class GroupSyncPlanner
{
    public const string ManagedGroupComment = "fng:managed";
    public const string UsersKey = "sid:" + WellKnownSids.Users;

    public static string KeyForSid(string sid) => "sid:" + sid.ToUpperInvariant();

    public static string KeyForName(string name) => "name:" + name.ToLowerInvariant();

    /// <summary>Validates a BUILTIN alias SID against the allow-list.</summary>
    public static bool IsAllowedBuiltinSid(string sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        if (!sid.StartsWith(WellKnownSids.BuiltinPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return int.TryParse(sid.AsSpan(WellKnownSids.BuiltinPrefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var rid)
            && WellKnownSids.AllowedBuiltinRids.Contains(rid);
    }

    public static (IReadOnlyList<GroupTarget> Targets, IReadOnlyList<GroupOp> Conflicts) Merge(GroupSyncInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var conflicts = new List<GroupOp>();
        var acc = new Dictionary<string, (string? Sid, string? Name, bool Auth, HashSet<string> Members, List<string> Maps)>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in input.Directives)
        {
            string key;
            if (d.Sid is not null && d.Name is null)
            {
                if (!IsAllowedBuiltinSid(d.Sid))
                {
                    conflicts.Add(new GroupOp(GroupOpKind.Conflict, "map:" + d.Map) { Reason = "SID is not in the BUILTIN allow-list" });
                    continue;
                }

                key = KeyForSid(d.Sid);
            }
            else if (d.Name is not null && d.Sid is null)
            {
                if (!LocalNameValidator.IsValidGroupName(d.Name))
                {
                    conflicts.Add(new GroupOp(GroupOpKind.Conflict, "map:" + d.Map) { Reason = "invalid local group name" });
                    continue;
                }

                key = KeyForName(d.Name);
            }
            else
            {
                conflicts.Add(new GroupOp(GroupOpKind.Conflict, "map:" + d.Map) { Reason = "exactly one of sid or name must be set" });
                continue;
            }

            if (!acc.TryGetValue(key, out var t))
            {
                t = (d.Sid?.ToUpperInvariant(), d.Name, false, new HashSet<string>(StringComparer.OrdinalIgnoreCase), []);
            }

            var auth = t.Auth || d.Authoritative;
            if (d.Authoritative && string.Equals(key, UsersKey, StringComparison.OrdinalIgnoreCase))
            {
                conflicts.Add(new GroupOp(GroupOpKind.Conflict, "map:" + d.Map) { Reason = "authoritative mode is not allowed for Users (S-1-5-32-545)" });
                auth = t.Auth;
            }

            foreach (var uid in d.Members)
            {
                if (input.EnabledUidToSid.TryGetValue(uid, out var sid))
                {
                    t.Members.Add(sid);
                }
            }

            t.Maps.Add(d.Map);
            acc[key] = (t.Sid, t.Name, auth, t.Members, t.Maps);
        }

        // Provisioned users are always members of Users (545); implicit and non-authoritative.
        if (!acc.TryGetValue(UsersKey, out var users))
        {
            users = (WellKnownSids.Users, null, false, new HashSet<string>(StringComparer.OrdinalIgnoreCase), []);
        }

        foreach (var sid in input.EnabledUidToSid.Values)
        {
            users.Members.Add(sid);
        }

        acc[UsersKey] = users;
        var targets = acc.Select(kv => new GroupTarget(kv.Key, kv.Value.Sid, kv.Value.Name, kv.Value.Auth, kv.Value.Members, kv.Value.Maps))
            .OrderBy(t => t.Key, StringComparer.Ordinal).ToList();
        return (targets, conflicts);
    }

    public static IReadOnlyList<GroupOp> Plan(GroupSyncInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var (targets, conflicts) = Merge(input);
        var ops = new List<GroupOp>(conflicts);
        var bySid = input.LocalGroups.ToDictionary(g => g.Sid, StringComparer.OrdinalIgnoreCase);
        var byName = input.LocalGroups.ToDictionary(g => g.Name, StringComparer.OrdinalIgnoreCase);
        var targetKeys = new HashSet<string>(targets.Select(t => t.Key), StringComparer.OrdinalIgnoreCase);

        foreach (var t in targets)
        {
            input.Ledger.TryGetValue(t.Key, out var led);
            string? groupSid;
            IReadOnlyList<string> current;
            if (t.Sid is not null)
            {
                if (!bySid.ContainsKey(t.Sid))
                {
                    ops.Add(new GroupOp(GroupOpKind.Conflict, t.Key) { Reason = "BUILTIN group not present on this system" });
                    continue;
                }

                groupSid = t.Sid;
                current = input.GetMembers(groupSid);
            }
            else if (byName.TryGetValue(t.Name!, out var g))
            {
                var managed = led is not null || string.Equals(g.Comment, ManagedGroupComment, StringComparison.Ordinal);
                if (!managed)
                {
                    ops.Add(new GroupOp(GroupOpKind.Conflict, t.Key) { Reason = "an unmanaged local group has this name" });
                    continue;
                }

                groupSid = g.Sid;
                current = input.GetMembers(groupSid);
            }
            else
            {
                ops.Add(new GroupOp(GroupOpKind.CreateGroup, t.Key) { GroupName = t.Name });
                groupSid = null;
                current = [];
            }

            var currentSet = new HashSet<string>(current, StringComparer.OrdinalIgnoreCase);
            foreach (var m in t.MemberSids.Order(StringComparer.OrdinalIgnoreCase))
            {
                if (!currentSet.Contains(m))
                {
                    ops.Add(new GroupOp(GroupOpKind.AddMember, t.Key) { GroupSid = groupSid, GroupName = t.Name, MemberSid = m });
                }
            }

            IEnumerable<string> removable;
            if (t.Authoritative)
            {
                removable = currentSet.Where(m => !t.MemberSids.Contains(m) && !IsExempt(input, m));
            }
            else
            {
                removable = (led?.AddedMembers ?? []).Where(m => currentSet.Contains(m) && !t.MemberSids.Contains(m));
            }

            foreach (var m in removable.Order(StringComparer.OrdinalIgnoreCase))
            {
                ops.Add(new GroupOp(GroupOpKind.RemoveMember, t.Key) { GroupSid = groupSid, GroupName = t.Name, MemberSid = m });
            }
        }

        // Groups no longer targeted: remove the members the agent added; delete groups it created once empty.
        foreach (var led in input.Ledger.Values.OrderBy(l => l.Key, StringComparer.Ordinal))
        {
            if (targetKeys.Contains(led.Key) || !bySid.ContainsKey(led.Sid))
            {
                continue;
            }

            var current = new HashSet<string>(input.GetMembers(led.Sid), StringComparer.OrdinalIgnoreCase);
            var remaining = new HashSet<string>(current, StringComparer.OrdinalIgnoreCase);
            foreach (var m in led.AddedMembers.Where(current.Contains).Order(StringComparer.OrdinalIgnoreCase))
            {
                ops.Add(new GroupOp(GroupOpKind.RemoveMember, led.Key) { GroupSid = led.Sid, GroupName = led.Name, MemberSid = m });
                remaining.Remove(m);
            }

            if (led.CreatedByAgent && remaining.Count == 0)
            {
                ops.Add(new GroupOp(GroupOpKind.DeleteGroup, led.Key) { GroupSid = led.Sid, GroupName = led.Name });
            }
        }

        return ops;
    }

    private static bool IsExempt(GroupSyncInput input, string sid)
        => WellKnownSids.IsProtectedMember(sid)
            || WellKnownSids.IsRid500(sid)
            || string.Equals(sid, input.Rid500Sid, StringComparison.OrdinalIgnoreCase)
            || string.Equals(sid, input.LapsAccountSid, StringComparison.OrdinalIgnoreCase);
}

/// <summary>Executes group operations and keeps the membership ledger.</summary>
public sealed class GroupSyncExecutor
{
    private readonly ILocalGroups _groups;
    private readonly AgentEventWriter _events;

    public GroupSyncExecutor(ILocalGroups groups, AgentEventWriter events)
    {
        _groups = groups;
        _events = events;
    }

    public SyncOutcome Execute(IReadOnlyList<GroupOp> ops, AgentLedger ledger)
    {
        ArgumentNullException.ThrowIfNull(ops);
        ArgumentNullException.ThrowIfNull(ledger);
        var failures = new List<ApplyFailure>();
        var created = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var failedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var changes = 0;
        foreach (var op in ops)
        {
            if (op.Kind == GroupOpKind.Conflict)
            {
                failures.Add(new ApplyFailure("grp|" + op.Key, op.Key, "conflict: " + op.Reason));
                _events.Warn(EventIds.AccountNameConflict, $"local group conflict {op.Key}: {op.Reason}");
                continue;
            }

            if (failedKeys.Contains(op.Key))
            {
                continue;
            }

            try
            {
                var sid = op.GroupSid ?? (created.TryGetValue(op.Key, out var c) ? c : null);
                switch (op.Kind)
                {
                    case GroupOpKind.CreateGroup:
                        sid = _groups.Create(op.GroupName!, GroupSyncPlanner.ManagedGroupComment);
                        created[op.Key] = sid;
                        ledger.Groups[op.Key] = new ManagedGroup { Key = op.Key, Sid = sid, Name = op.GroupName!, CreatedByAgent = true };
                        break;
                    case GroupOpKind.AddMember:
                        _groups.AddMember(sid ?? throw new InvalidOperationException("group SID unknown"), op.MemberSid!);
                        var led = LedgerFor(ledger, op.Key, sid, op.GroupName);
                        if (!led.AddedMembers.Contains(op.MemberSid!, StringComparer.OrdinalIgnoreCase))
                        {
                            led.AddedMembers.Add(op.MemberSid!);
                        }

                        break;
                    case GroupOpKind.RemoveMember:
                        _groups.RemoveMember(sid ?? throw new InvalidOperationException("group SID unknown"), op.MemberSid!);
                        if (ledger.Groups.TryGetValue(op.Key, out var l))
                        {
                            l.AddedMembers.RemoveAll(m => string.Equals(m, op.MemberSid, StringComparison.OrdinalIgnoreCase));
                        }

                        break;
                    case GroupOpKind.DeleteGroup:
                        _groups.Delete(sid!);
                        ledger.Groups.Remove(op.Key);
                        break;
                    default:
                        throw new InvalidOperationException($"unknown group op {op.Kind}");
                }

                changes++;
            }
            catch (Exception ex) when (ex is InvalidOperationException or UnauthorizedAccessException
                or System.ComponentModel.Win32Exception or IOException)
            {
                failedKeys.Add(op.Key);
                failures.Add(new ApplyFailure("grp|" + op.Key, op.Key, $"{op.Kind}: {ex.Message}"));
            }
        }

        // Keep ledger entries for targeted groups even when nothing was added this cycle.
        if (changes > 0)
        {
            _events.Info(EventIds.GroupMembershipChanged, $"local group membership changed ({changes} operations)");
        }

        return new SyncOutcome(failures, changes);
    }

    private static ManagedGroup LedgerFor(AgentLedger ledger, string key, string sid, string? name)
    {
        if (!ledger.Groups.TryGetValue(key, out var g))
        {
            g = new ManagedGroup { Key = key, Sid = sid, Name = name ?? sid, CreatedByAgent = false };
            ledger.Groups[key] = g;
        }

        return g;
    }
}
