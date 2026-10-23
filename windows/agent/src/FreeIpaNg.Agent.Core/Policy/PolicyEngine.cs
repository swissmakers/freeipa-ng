using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.State;

namespace FreeIpaNg.Agent.Core.Policy;

/// <summary>An item to apply. <see cref="Previous"/> is the original snapshot when the key is already in the ledger.</summary>
public sealed record PolicyApply(string Key, JsonObject Item, JsonObject? Previous, string? Sid);

/// <summary>A ledger entry to revert to its snapshot.</summary>
public sealed record PolicyRevert(string Key, JsonObject Item, JsonObject? Previous, string? Sid);

public sealed record PolicyChangeResult(string Key, bool Success, string? Error, JsonObject? Snapshot)
{
    public static PolicyChangeResult Ok(string key, JsonObject? snapshot) => new(key, true, null, snapshot);

    public static PolicyChangeResult Fail(string key, string error, JsonObject? snapshot = null) => new(key, false, error, snapshot);
}

/// <summary>One family of item types (design §13.10 <c>IPolicyModule</c>).</summary>
public interface IPolicyModule
{
    /// <summary>Stable module name stored in the ledger.</summary>
    string Name { get; }

    bool CanHandle(string type, bool userScope);

    /// <summary>For each change: take a snapshot if <see cref="PolicyApply.Previous"/> is null, then apply.</summary>
    Task<IReadOnlyList<PolicyChangeResult>> ApplyAsync(IReadOnlyList<PolicyApply> changes, CancellationToken cancellationToken);

    Task<IReadOnlyList<PolicyChangeResult>> RevertAsync(IReadOnlyList<PolicyRevert> changes, CancellationToken cancellationToken);

    /// <summary>Removes artefacts the module owns that are not desired (e.g. orphaned firewall rules).</summary>
    Task CleanupAsync(IReadOnlyList<string> desiredKeys, CancellationToken cancellationToken) => Task.CompletedTask;
}

public static class Snapshots
{
    public static JsonObject Absent() => new() { ["absent"] = true };

    public static bool IsAbsent(JsonObject? snapshot) => snapshot is not null && snapshot["absent"] is JsonValue v && v.GetValue<bool>();
}

public sealed class PolicyApplyResult
{
    public List<ApplyFailure> Failures { get; } = [];

    public int Applied { get; set; }

    public int Reverted { get; set; }

    public int Deferred { get; set; }

    public bool HasFailures => Failures.Count > 0;

    public void Merge(PolicyApplyResult other)
    {
        ArgumentNullException.ThrowIfNull(other);
        Failures.AddRange(other.Failures);
        Applied += other.Applied;
        Reverted += other.Reverted;
        Deferred += other.Deferred;
    }
}

/// <summary>
/// The policy engine (design §13.10): ledger − desired is reverted in reverse application order; new or
/// changed keys are snapshotted (once) and applied in the fixed module order. One failed item never aborts
/// the others.
/// </summary>
public sealed class PolicyEngine
{
    /// <summary>Fixed module order: registry → secedit → audit → firewall → services → certificates → (user) registry → drive maps.</summary>
    public static readonly IReadOnlyList<string> ModuleOrder =
    [
        "registry", "secedit", "audit", "firewall", "service", "certificate", "user-registry", "drive-map",
    ];

    private const int MaxFailureEvents = 20;

    private readonly IReadOnlyList<IPolicyModule> _modules;
    private readonly AgentEventWriter _events;
    private readonly IClock _clock;

    public PolicyEngine(IEnumerable<IPolicyModule> modules, AgentEventWriter events, IClock clock)
    {
        ArgumentNullException.ThrowIfNull(modules);
        _modules = modules.OrderBy(m => IndexOf(m.Name)).ToList();
        _events = events;
        _clock = clock;
    }

    /// <summary>Applies the machine set and the per-user sets of the users whose SID is known.</summary>
    /// <param name="policy">The policy section.</param>
    /// <param name="ledger">The agent ledger (updated in place).</param>
    /// <param name="userSids">uid → SID of managed, enabled accounts.</param>
    /// <param name="isHiveLoaded">Whether a user's registry hive is loaded (user registry is deferred otherwise).</param>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task<PolicyApplyResult> ApplyAsync(PolicySection policy, AgentLedger ledger, IReadOnlyDictionary<string, string> userSids,
        Func<string, bool> isHiveLoaded, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(ledger);
        ArgumentNullException.ThrowIfNull(userSids);
        ArgumentNullException.ThrowIfNull(isHiveLoaded);
        var result = await ReconcileAsync(null, policy.Machine, ledger.Policy.Machine, ledger.Policy, _ => true, cancellationToken);

        var sids = new HashSet<string>(userSids.Values, StringComparer.OrdinalIgnoreCase);
        foreach (var (uid, sid) in userSids.OrderBy(kv => kv.Key, StringComparer.Ordinal))
        {
            var target = GetUserLedger(ledger, sid);
            var loaded = isHiveLoaded(sid);
            result.Merge(await ReconcileAsync(sid, policy.ForUser(uid), target, ledger.Policy,
                m => m != "user-registry" || loaded, cancellationToken));
        }

        // Users that are no longer provisioned: revert what can be reverted now.
        foreach (var sid in ledger.Policy.Users.Keys.Where(s => !sids.Contains(s)).ToList())
        {
            var target = ledger.Policy.Users[sid];
            var loaded = isHiveLoaded(sid);
            result.Merge(await ReconcileAsync(sid, [], target, ledger.Policy, m => m != "user-registry" || loaded, cancellationToken));
            if (target.Count == 0)
            {
                ledger.Policy.Users.Remove(sid);
            }
        }

        EmitSummary(policy.Digest, result);
        return result;
    }

    /// <summary>Applies one user's set (logon-time; design §13.10 user registry).</summary>
    public async Task<PolicyApplyResult> ApplyUserAsync(PolicySection policy, AgentLedger ledger, string uid, string sid, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(ledger);
        var target = GetUserLedger(ledger, sid);
        return await ReconcileAsync(sid, policy.ForUser(uid), target, ledger.Policy, _ => true, cancellationToken);
    }

    /// <summary>Reverts the whole ledger (unjoin, rollback).</summary>
    public async Task<PolicyApplyResult> RevertAllAsync(AgentLedger ledger, Func<string, bool> isHiveLoaded, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ledger);
        ArgumentNullException.ThrowIfNull(isHiveLoaded);
        var result = new PolicyApplyResult();
        foreach (var sid in ledger.Policy.Users.Keys.ToList())
        {
            var loaded = isHiveLoaded(sid);
            result.Merge(await ReconcileAsync(sid, [], ledger.Policy.Users[sid], ledger.Policy, m => m != "user-registry" || loaded, cancellationToken));
            if (ledger.Policy.Users[sid].Count == 0)
            {
                ledger.Policy.Users.Remove(sid);
            }
        }

        result.Merge(await ReconcileAsync(null, [], ledger.Policy.Machine, ledger.Policy, _ => true, cancellationToken));
        return result;
    }

    private static Dictionary<string, PolicyLedgerEntry> GetUserLedger(AgentLedger ledger, string sid)
    {
        if (!ledger.Policy.Users.TryGetValue(sid, out var target))
        {
            target = new Dictionary<string, PolicyLedgerEntry>(StringComparer.Ordinal);
            ledger.Policy.Users[sid] = target;
        }

        return target;
    }

    private async Task<PolicyApplyResult> ReconcileAsync(
        string? sid,
        IReadOnlyList<PolicyEntry> entries,
        Dictionary<string, PolicyLedgerEntry> ledger,
        PolicyLedger root,
        Func<string, bool> moduleActive,
        CancellationToken cancellationToken)
    {
        var result = new PolicyApplyResult();
        var userTarget = sid is not null;
        var desired = new List<(ValidatedItem Item, IPolicyModule Module, PolicyEntry Entry)>();
        var protectedKeys = new HashSet<string>(StringComparer.Ordinal);

        foreach (var e in entries)
        {
            if (!PolicyItemValidator.TryValidate(e.Key, e.Item, out var v, out var error))
            {
                protectedKeys.Add(e.Key);
                result.Failures.Add(new ApplyFailure(e.Key, ItemId(e.Item), error ?? "invalid item"));
                continue;
            }

            if (v!.UserScope != userTarget)
            {
                protectedKeys.Add(e.Key);
                result.Failures.Add(new ApplyFailure(e.Key, ItemId(e.Item), userTarget ? "machine item in a user set" : "user item in the machine set"));
                continue;
            }

            var module = _modules.FirstOrDefault(m => m.CanHandle(v.Type, v.UserScope));
            if (module is null)
            {
                protectedKeys.Add(e.Key);
                result.Failures.Add(new ApplyFailure(e.Key, ItemId(e.Item), "no module for item type"));
                continue;
            }

            if (!moduleActive(module.Name))
            {
                protectedKeys.Add(e.Key);
                result.Deferred++;
                continue;
            }

            if (desired.Any(d => d.Item.Key == v.Key))
            {
                result.Failures.Add(new ApplyFailure(e.Key, ItemId(e.Item), "duplicate precedence key"));
                continue;
            }

            desired.Add((v, module, e));
        }

        var desiredKeys = new HashSet<string>(desired.Select(d => d.Item.Key), StringComparer.Ordinal);

        // 1. Revert ledger − desired, newest first, modules in reverse order.
        var removed = ledger.Values
            .Where(l => !desiredKeys.Contains(l.Key) && !protectedKeys.Contains(l.Key) && moduleActive(l.Module))
            .OrderByDescending(l => l.Order)
            .ToList();
        foreach (var module in _modules.Reverse())
        {
            var batch = removed.Where(l => l.Module == module.Name)
                .Select(l => new PolicyRevert(l.Key, l.Item, l.Previous, sid))
                .ToList();
            if (batch.Count == 0)
            {
                continue;
            }

            foreach (var r in await SafeRevertAsync(module, batch, cancellationToken))
            {
                if (r.Success)
                {
                    ledger.Remove(r.Key);
                    result.Reverted++;
                    _events.Info(EventIds.PolicyItemReverted, $"policy item reverted key={r.Key}");
                }
                else if (ledger.TryGetValue(r.Key, out var l))
                {
                    l.Status = LedgerStatus.Failed;
                    l.Error = "revert: " + r.Error;
                    result.Failures.Add(new ApplyFailure(r.Key, l.ItemId ?? string.Empty, "revert failed: " + r.Error));
                }
            }
        }

        // Entries of unknown modules (e.g. from a newer agent) are dropped from the ledger without action.
        foreach (var stale in ledger.Values.Where(l => !_modules.Any(m => m.Name == l.Module)).Select(l => l.Key).ToList())
        {
            ledger.Remove(stale);
        }

        // 2. Apply new or changed keys in module order.
        foreach (var module in _modules)
        {
            var mine = desired.Where(d => d.Module == module).ToList();
            var batch = new List<PolicyApply>();
            foreach (var d in mine)
            {
                ledger.TryGetValue(d.Item.Key, out var existing);
                if (existing is not null && existing.Status == LedgerStatus.Applied
                    && string.Equals(existing.ItemDigest, d.Item.Digest, StringComparison.Ordinal))
                {
                    continue;
                }

                batch.Add(new PolicyApply(d.Item.Key, d.Item.Item, existing?.Previous, sid));
            }

            if (batch.Count > 0)
            {
                var byKey = mine.ToDictionary(d => d.Item.Key, StringComparer.Ordinal);
                foreach (var r in await SafeApplyAsync(module, batch, cancellationToken))
                {
                    var d = byKey[r.Key];
                    ledger.TryGetValue(r.Key, out var existing);
                    var previous = existing?.Previous ?? r.Snapshot;
                    if (!r.Success && existing is null && previous is null)
                    {
                        result.Failures.Add(new ApplyFailure(r.Key, ItemId(d.Item.Item), r.Error ?? "failed"));
                        continue;
                    }

                    ledger[r.Key] = new PolicyLedgerEntry
                    {
                        Key = r.Key,
                        Module = module.Name,
                        ItemDigest = d.Item.Digest,
                        Item = (JsonObject)d.Item.Item.DeepClone(),
                        ItemId = ItemId(d.Item.Item),
                        Policy = d.Entry.Policy,
                        Revision = d.Entry.Revision,
                        Previous = previous is null ? null : (JsonObject)previous.DeepClone(),
                        AppliedAt = _clock.UtcNow,
                        Status = r.Success ? LedgerStatus.Applied : LedgerStatus.Failed,
                        Error = r.Success ? null : r.Error,
                        Order = existing?.Order ?? root.NextOrder++,
                    };
                    if (r.Success)
                    {
                        result.Applied++;
                    }
                    else
                    {
                        result.Failures.Add(new ApplyFailure(r.Key, ItemId(d.Item.Item), r.Error ?? "failed"));
                    }
                }
            }

            if (moduleActive(module.Name) && PolicyItemTypes.Supported.Any(t => module.CanHandle(t, userTarget)))
            {
                try
                {
                    await module.CleanupAsync(mine.Select(d => d.Item.Key).ToList(), cancellationToken);
                }
                catch (Exception ex) when (IsModuleException(ex))
                {
                    result.Failures.Add(new ApplyFailure("module|" + module.Name, module.Name, "cleanup: " + ex.Message));
                }
            }
        }

        return result;
    }

    private static async Task<IReadOnlyList<PolicyChangeResult>> SafeApplyAsync(IPolicyModule module, IReadOnlyList<PolicyApply> batch, CancellationToken ct)
    {
        try
        {
            var results = await module.ApplyAsync(batch, ct);
            return Complete(batch.Select(b => b.Key), results);
        }
        catch (Exception ex) when (IsModuleException(ex))
        {
            return batch.Select(b => PolicyChangeResult.Fail(b.Key, ex.Message)).ToList();
        }
    }

    private static async Task<IReadOnlyList<PolicyChangeResult>> SafeRevertAsync(IPolicyModule module, IReadOnlyList<PolicyRevert> batch, CancellationToken ct)
    {
        try
        {
            var results = await module.RevertAsync(batch, ct);
            return Complete(batch.Select(b => b.Key), results);
        }
        catch (Exception ex) when (IsModuleException(ex))
        {
            return batch.Select(b => PolicyChangeResult.Fail(b.Key, ex.Message)).ToList();
        }
    }

    /// <summary>Every key of a batch gets exactly one result.</summary>
    private static List<PolicyChangeResult> Complete(IEnumerable<string> keys, IReadOnlyList<PolicyChangeResult> results)
    {
        var map = new Dictionary<string, PolicyChangeResult>(StringComparer.Ordinal);
        foreach (var r in results)
        {
            map[r.Key] = r;
        }

        return keys.Select(k => map.TryGetValue(k, out var r) ? r : PolicyChangeResult.Fail(k, "module returned no result")).ToList();
    }

    internal static bool IsModuleException(Exception ex)
        => ex is not OperationCanceledException and not OutOfMemoryException and not StackOverflowException;

    private void EmitSummary(string digest, PolicyApplyResult result)
    {
        foreach (var f in result.Failures.Take(MaxFailureEvents))
        {
            _events.Warn(EventIds.PolicyItemFailed, $"policy item failed key={f.Key} id={f.Id}: {f.Error}");
        }

        if (result.Applied > 0 || result.Reverted > 0)
        {
            _events.Info(EventIds.PolicyApplied,
                $"policy applied digest={digest} applied={result.Applied} reverted={result.Reverted} failed={result.Failures.Count} deferred={result.Deferred}");
        }
    }

    private static string ItemId(JsonObject item) => item["id"] is JsonValue v && v.TryGetValue<string>(out var s) ? s : string.Empty;

    private static int IndexOf(string module)
    {
        for (var i = 0; i < ModuleOrder.Count; i++)
        {
            if (ModuleOrder[i] == module)
            {
                return i;
            }
        }

        return ModuleOrder.Count;
    }
}
