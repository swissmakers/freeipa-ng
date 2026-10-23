using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Abstractions;

namespace FreeIpaNg.Agent.Core.Policy.Modules;

/// <summary>Registry.pol special value names (design §9.2, §13.10).</summary>
public static class PolNames
{
    public const string DeletePrefix = "**del.";
    public const string SoftPrefix = "**soft.";
    public const string DeleteAllValues = "**delvals.";
    public const string DeleteKeys = "**DeleteKeys";

    /// <summary>The data Windows writes for <c>**del.</c> / <c>**delvals.</c> entries (a single space).</summary>
    public static RegistryValue Marker => RegistryValue.Sz(" ");

    public static IReadOnlyList<string> ParseKeyList(RegistryValue? value)
        => value is null || value.Kind is not (RegValueKind.Sz or RegValueKind.ExpandSz)
            ? []
            : value.AsString().Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    public static RegistryValue FormatKeyList(IEnumerable<string> keys) => RegistryValue.Sz(string.Join(';', keys) + ";");
}

/// <summary>
/// Machine registry items through the local GPO (<c>IGroupPolicyObject</c>, design §13.10). Delete actions are
/// written as Registry.pol special values so the registry client-side extension interprets them. One
/// <see cref="IRegistryPolicySession.Save"/> per batch. Keys outside the two Policies prefixes tattoo the live
/// registry; their live value is snapshotted and restored on revert.
/// </summary>
public sealed class RegistryPolicyModule : IPolicyModule
{
    private readonly IRegistryPolicyStore _store;
    private readonly IMachineRegistry _live;

    public RegistryPolicyModule(IRegistryPolicyStore store, IMachineRegistry live)
    {
        _store = store;
        _live = live;
    }

    public string Name => "registry";

    public bool CanHandle(string type, bool userScope) => type == PolicyItemTypes.Registry && !userScope;

    public Task<IReadOnlyList<PolicyChangeResult>> ApplyAsync(IReadOnlyList<PolicyApply> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changes);
        var results = new List<PolicyChangeResult>();
        var pending = new List<(string Key, JsonObject Snapshot)>();
        using var session = _store.OpenMachine();
        foreach (var c in changes)
        {
            JsonObject? snapshot = c.Previous;
            try
            {
                var item = RegistryItem.Parse(c.Item);
                snapshot ??= Capture(session, item);
                Write(session, item);
                pending.Add((c.Key, snapshot));
            }
            catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
            {
                results.Add(PolicyChangeResult.Fail(c.Key, ex.Message, snapshot));
            }
        }

        try
        {
            if (pending.Count > 0)
            {
                session.Save();
            }

            results.AddRange(pending.Select(p => PolicyChangeResult.Ok(p.Key, p.Snapshot)));
        }
        catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
        {
            results.AddRange(pending.Select(p => PolicyChangeResult.Fail(p.Key, "local GPO save failed: " + ex.Message, p.Snapshot)));
        }

        return Task.FromResult<IReadOnlyList<PolicyChangeResult>>(results);
    }

    public Task<IReadOnlyList<PolicyChangeResult>> RevertAsync(IReadOnlyList<PolicyRevert> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changes);
        var results = new List<PolicyChangeResult>();
        var pending = new List<(string Key, RegistryItem Item, JsonObject? Snapshot)>();
        using (var session = _store.OpenMachine())
        {
            foreach (var c in changes)
            {
                try
                {
                    var item = RegistryItem.Parse(c.Item);
                    Restore(session, item, c.Previous);
                    pending.Add((c.Key, item, c.Previous));
                }
                catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
                {
                    results.Add(PolicyChangeResult.Fail(c.Key, ex.Message));
                }
            }

            try
            {
                if (pending.Count > 0)
                {
                    session.Save();
                }
            }
            catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
            {
                results.AddRange(pending.Select(p => PolicyChangeResult.Fail(p.Key, "local GPO save failed: " + ex.Message)));
                return Task.FromResult<IReadOnlyList<PolicyChangeResult>>(results);
            }
        }

        foreach (var (key, item, snapshot) in pending)
        {
            try
            {
                RestoreLive(item, snapshot);
                results.Add(PolicyChangeResult.Ok(key, null));
            }
            catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
            {
                results.Add(PolicyChangeResult.Fail(key, "restoring the tattooed value failed: " + ex.Message));
            }
        }

        return Task.FromResult<IReadOnlyList<PolicyChangeResult>>(results);
    }

    /// <summary>The (key, value name) pairs in the GPO that an item touches.</summary>
    internal static IReadOnlyList<(string Key, string Name)> AffectedPolEntries(RegistryItem item)
        => item.Action switch
        {
            RegistryAction.Set or RegistryAction.SetIfAbsent or RegistryAction.Delete =>
            [
                (item.Key, item.Name), (item.Key, PolNames.DeletePrefix + item.Name), (item.Key, PolNames.SoftPrefix + item.Name),
            ],
            RegistryAction.DeleteAllValues => [(item.Key, PolNames.DeleteAllValues)],
            _ => [],
        };

    private JsonObject Capture(IRegistryPolicySession session, RegistryItem item)
    {
        var pol = new JsonArray();
        foreach (var (k, n) in AffectedPolEntries(item))
        {
            pol.Add(new JsonObject { ["key"] = k, ["name"] = n, ["value"] = session.GetValue(k, n)?.ToJson() });
        }

        var snap = new JsonObject { ["pol"] = pol };
        if (item.Action == RegistryAction.DeleteKey)
        {
            var (parent, leaf) = item.SplitKey();
            snap["had_token"] = PolNames.ParseKeyList(session.GetValue(parent, PolNames.DeleteKeys)).Contains(leaf, StringComparer.OrdinalIgnoreCase);
        }

        if (item.Action == RegistryAction.CreateKey)
        {
            snap["key_existed"] = session.KeyExists(item.Key);
        }

        if (!item.IsPolicyKey)
        {
            snap["live"] = CaptureLive(item);
        }

        return snap;
    }

    private JsonObject CaptureLive(RegistryItem item)
    {
        switch (item.Action)
        {
            case RegistryAction.Set:
            case RegistryAction.SetIfAbsent:
            case RegistryAction.Delete:
            {
                var v = _live.Read(null, item.Key, item.Name);
                return v is null ? Snapshots.Absent() : new JsonObject { ["value"] = v.ToJson() };
            }

            case RegistryAction.DeleteAllValues:
            {
                var values = new JsonArray();
                foreach (var kv in _live.ReadAll(null, item.Key))
                {
                    values.Add(new JsonObject { ["name"] = kv.Key, ["value"] = kv.Value.ToJson() });
                }

                return new JsonObject { ["values"] = values };
            }

            case RegistryAction.CreateKey:
                return new JsonObject { ["key_existed"] = _live.KeyExists(null, item.Key) };
            default:
                // A deleted subtree is not captured; reverting delete_key does not restore it (documented).
                return new JsonObject { ["not_restorable"] = true };
        }
    }

    internal static void Write(IRegistryPolicySession session, RegistryItem item)
    {
        switch (item.Action)
        {
            case RegistryAction.Set:
                session.DeleteValue(item.Key, PolNames.DeletePrefix + item.Name);
                session.DeleteValue(item.Key, PolNames.SoftPrefix + item.Name);
                session.SetValue(item.Key, item.Name, item.Value!);
                break;
            case RegistryAction.SetIfAbsent:
                session.DeleteValue(item.Key, item.Name);
                session.DeleteValue(item.Key, PolNames.DeletePrefix + item.Name);
                session.SetValue(item.Key, PolNames.SoftPrefix + item.Name, item.Value!);
                break;
            case RegistryAction.Delete:
                session.DeleteValue(item.Key, item.Name);
                session.DeleteValue(item.Key, PolNames.SoftPrefix + item.Name);
                session.SetValue(item.Key, PolNames.DeletePrefix + item.Name, PolNames.Marker);
                break;
            case RegistryAction.DeleteAllValues:
                session.SetValue(item.Key, PolNames.DeleteAllValues, PolNames.Marker);
                break;
            case RegistryAction.DeleteKey:
            {
                var (parent, leaf) = item.SplitKey();
                if (parent.Length == 0)
                {
                    throw new InvalidOperationException("delete_key needs a parent key");
                }

                var tokens = PolNames.ParseKeyList(session.GetValue(parent, PolNames.DeleteKeys)).ToList();
                if (!tokens.Contains(leaf, StringComparer.OrdinalIgnoreCase))
                {
                    tokens.Add(leaf);
                }

                session.SetValue(parent, PolNames.DeleteKeys, PolNames.FormatKeyList(tokens));
                break;
            }

            case RegistryAction.CreateKey:
                session.CreateKey(item.Key);
                break;
            default:
                throw new InvalidOperationException("unknown registry action");
        }
    }

    internal static void Restore(IRegistryPolicySession session, RegistryItem item, JsonObject? snapshot)
    {
        if (item.Action == RegistryAction.DeleteKey)
        {
            var (parent, leaf) = item.SplitKey();
            var hadToken = snapshot?["had_token"] is JsonValue ht && ht.GetValue<bool>();
            if (!hadToken)
            {
                var tokens = PolNames.ParseKeyList(session.GetValue(parent, PolNames.DeleteKeys))
                    .Where(t => !string.Equals(t, leaf, StringComparison.OrdinalIgnoreCase)).ToList();
                if (tokens.Count == 0)
                {
                    session.DeleteValue(parent, PolNames.DeleteKeys);
                }
                else
                {
                    session.SetValue(parent, PolNames.DeleteKeys, PolNames.FormatKeyList(tokens));
                }
            }

            return;
        }

        if (item.Action == RegistryAction.CreateKey)
        {
            var existed = snapshot?["key_existed"] is JsonValue ke && ke.GetValue<bool>();
            if (!existed)
            {
                session.DeleteKeyIfEmpty(item.Key);
            }

            return;
        }

        var recorded = new Dictionary<(string, string), JsonObject?>();
        if (snapshot?["pol"] is JsonArray pol)
        {
            foreach (var n in pol.OfType<JsonObject>())
            {
                recorded[((string)n["key"]!, (string)n["name"]!)] = n["value"] as JsonObject;
            }
        }

        foreach (var (k, name) in AffectedPolEntries(item))
        {
            if (recorded.TryGetValue((k, name), out var v) && v is not null)
            {
                session.SetValue(k, name, RegistryValue.FromJson(v));
            }
            else
            {
                session.DeleteValue(k, name);
            }
        }

        session.DeleteKeyIfEmpty(item.Key);
    }

    private void RestoreLive(RegistryItem item, JsonObject? snapshot)
    {
        if (item.IsPolicyKey || snapshot?["live"] is not JsonObject live)
        {
            return;
        }

        switch (item.Action)
        {
            case RegistryAction.Set:
            case RegistryAction.SetIfAbsent:
            case RegistryAction.Delete:
                if (Snapshots.IsAbsent(live))
                {
                    _live.DeleteValue(null, item.Key, item.Name);
                }
                else if (live["value"] is JsonObject v)
                {
                    _live.Write(null, item.Key, item.Name, RegistryValue.FromJson(v));
                }

                break;
            case RegistryAction.DeleteAllValues:
                if (live["values"] is JsonArray values)
                {
                    foreach (var n in values.OfType<JsonObject>())
                    {
                        _live.Write(null, item.Key, (string)n["name"]!, RegistryValue.FromJson((JsonObject)n["value"]!));
                    }
                }

                break;
            default:
                break;
        }
    }
}

/// <summary>
/// User-scope registry items written directly into <c>HKU\&lt;SID&gt;</c> while the hive is loaded
/// (design §13.10; <b>[VERIFY T-13]</b>). Each change is snapshotted and restored on revert.
/// </summary>
public sealed class UserRegistryModule : IPolicyModule
{
    private readonly IUserHiveWriter _hive;

    public UserRegistryModule(IUserHiveWriter hive)
    {
        _hive = hive;
    }

    public string Name => "user-registry";

    public bool CanHandle(string type, bool userScope) => type == PolicyItemTypes.Registry && userScope;

    public Task<IReadOnlyList<PolicyChangeResult>> ApplyAsync(IReadOnlyList<PolicyApply> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changes);
        var results = new List<PolicyChangeResult>();
        foreach (var c in changes)
        {
            JsonObject? snapshot = c.Previous;
            try
            {
                var sid = c.Sid ?? throw new InvalidOperationException("user item without SID");
                if (!_hive.IsHiveLoaded(sid))
                {
                    throw new InvalidOperationException("user hive is not loaded");
                }

                var item = RegistryItem.Parse(c.Item);
                snapshot ??= Capture(sid, item);
                Apply(sid, item);
                results.Add(PolicyChangeResult.Ok(c.Key, snapshot));
            }
            catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
            {
                results.Add(PolicyChangeResult.Fail(c.Key, ex.Message, snapshot));
            }
        }

        return Task.FromResult<IReadOnlyList<PolicyChangeResult>>(results);
    }

    public Task<IReadOnlyList<PolicyChangeResult>> RevertAsync(IReadOnlyList<PolicyRevert> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changes);
        var results = new List<PolicyChangeResult>();
        foreach (var c in changes)
        {
            try
            {
                var sid = c.Sid ?? throw new InvalidOperationException("user item without SID");
                if (!_hive.IsHiveLoaded(sid))
                {
                    throw new InvalidOperationException("user hive is not loaded");
                }

                Revert(sid, RegistryItem.Parse(c.Item), c.Previous);
                results.Add(PolicyChangeResult.Ok(c.Key, null));
            }
            catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
            {
                results.Add(PolicyChangeResult.Fail(c.Key, ex.Message));
            }
        }

        return Task.FromResult<IReadOnlyList<PolicyChangeResult>>(results);
    }

    private JsonObject Capture(string sid, RegistryItem item)
    {
        switch (item.Action)
        {
            case RegistryAction.Set:
            case RegistryAction.SetIfAbsent:
            case RegistryAction.Delete:
            {
                var v = _hive.Read(sid, item.Key, item.Name);
                return v is null ? Snapshots.Absent() : new JsonObject { ["value"] = v.ToJson() };
            }

            case RegistryAction.DeleteAllValues:
            {
                var values = new JsonArray();
                foreach (var kv in _hive.ReadAll(sid, item.Key))
                {
                    values.Add(new JsonObject { ["name"] = kv.Key, ["value"] = kv.Value.ToJson() });
                }

                return new JsonObject { ["values"] = values };
            }

            case RegistryAction.CreateKey:
                return new JsonObject { ["key_existed"] = _hive.KeyExists(sid, item.Key) };
            default:
                return new JsonObject { ["not_restorable"] = true };
        }
    }

    private void Apply(string sid, RegistryItem item)
    {
        switch (item.Action)
        {
            case RegistryAction.Set:
                _hive.Write(sid, item.Key, item.Name, item.Value!);
                break;
            case RegistryAction.SetIfAbsent:
                if (_hive.Read(sid, item.Key, item.Name) is null)
                {
                    _hive.Write(sid, item.Key, item.Name, item.Value!);
                }

                break;
            case RegistryAction.Delete:
                _hive.DeleteValue(sid, item.Key, item.Name);
                break;
            case RegistryAction.DeleteAllValues:
                foreach (var name in _hive.ReadAll(sid, item.Key).Keys.ToList())
                {
                    _hive.DeleteValue(sid, item.Key, name);
                }

                break;
            case RegistryAction.DeleteKey:
                _hive.DeleteKeyTree(sid, item.Key);
                break;
            case RegistryAction.CreateKey:
                _hive.CreateKey(sid, item.Key);
                break;
            default:
                throw new InvalidOperationException("unknown registry action");
        }
    }

    private void Revert(string sid, RegistryItem item, JsonObject? snapshot)
    {
        switch (item.Action)
        {
            case RegistryAction.Set:
            case RegistryAction.SetIfAbsent:
            case RegistryAction.Delete:
                if (snapshot is null || Snapshots.IsAbsent(snapshot))
                {
                    _hive.DeleteValue(sid, item.Key, item.Name);
                }
                else if (snapshot["value"] is JsonObject v)
                {
                    _hive.Write(sid, item.Key, item.Name, RegistryValue.FromJson(v));
                }

                break;
            case RegistryAction.DeleteAllValues:
                if (snapshot?["values"] is JsonArray values)
                {
                    foreach (var n in values.OfType<JsonObject>())
                    {
                        _hive.Write(sid, item.Key, (string)n["name"]!, RegistryValue.FromJson((JsonObject)n["value"]!));
                    }
                }

                break;
            default:
                // create_key: an empty key that fng created is left in place (deleting a key tree on revert
                // could remove data written later by applications). delete_key: not restorable (documented).
                break;
        }
    }
}
