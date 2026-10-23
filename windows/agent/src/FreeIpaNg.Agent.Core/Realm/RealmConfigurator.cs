using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Protocol;

namespace FreeIpaNg.Agent.Core.Realm;

public enum KsetupOpKind
{
    SetRealm,
    DelKdc,
    AddKdc,
    DelKpasswd,
    AddKpasswd,
    SetEncTypeAttr,
    SetRealmFlags,
    DelHostToRealmMap,
    AddHostToRealmMap,
    RemoveMapAll,
}

public sealed record KsetupOp(KsetupOpKind Kind, string Realm, string? Value = null, IReadOnlyList<string>? Values = null)
{
    public override string ToString() => Values is null ? $"{Kind} {Realm} {Value}" : $"{Kind} {Realm} {string.Join(' ', Values)}";
}

/// <summary>Desired realm-member state derived from the realm section.</summary>
public sealed record RealmSpec(
    string Realm,
    IReadOnlyList<string> Kdcs,
    IReadOnlyList<string> Kpasswd,
    IReadOnlyList<string> Enctypes,
    IReadOnlyList<string> RealmFlags,
    IReadOnlyList<string> RealmDomains)
{
    /// <summary>Realm flags allowed in 5.0: <c>tcpsupported</c> only (<c>delegate</c>, <c>ncsupported</c>, <c>rc4</c> are never set, §13.5).</summary>
    public static readonly IReadOnlySet<string> AllowedFlags = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "tcpsupported" };

    public static RealmSpec From(RealmSection realm)
    {
        ArgumentNullException.ThrowIfNull(realm);
        var kdcs = realm.Kdcs.Count > 0 ? realm.Kdcs : realm.Servers;
        var kpw = realm.Kpasswd.Count > 0 ? realm.Kpasswd : kdcs.Take(3).ToList();
        var flags = realm.RealmFlags.Where(f => AllowedFlags.Contains(f)).Select(f => f.ToLowerInvariant()).Distinct().ToList();
        var domains = realm.RealmDomains.Count > 0 ? realm.RealmDomains : [realm.Domain];
        return new RealmSpec(realm.Realm.ToUpperInvariant(), kdcs, kpw, realm.Enctypes, flags, domains.Distinct(StringComparer.OrdinalIgnoreCase).ToList());
    }

    public int FlagsValue()
    {
        var v = 0;
        foreach (var f in RealmFlags)
        {
            v |= f switch
            {
                "tcpsupported" => 0x02,
                _ => 0,
            };
        }

        return v;
    }
}

/// <summary>
/// The ksetup plan (design §13.5): desired state diffed against <c>/dumpstate</c>, so re-runs are no-ops.
/// User mappings are handled by account sync; <c>/setcomputerpassword</c> by enrollment and rotation.
/// </summary>
public static class RealmPlanner
{
    public static IReadOnlyList<KsetupOp> Plan(RealmSpec desired, KsetupState current)
    {
        ArgumentNullException.ThrowIfNull(desired);
        ArgumentNullException.ThrowIfNull(current);
        var ops = new List<KsetupOp>();
        var realm = desired.Realm;
        if (!string.Equals(current.DefaultRealm, realm, StringComparison.OrdinalIgnoreCase) || current.Realm(realm) is null)
        {
            ops.Add(new KsetupOp(KsetupOpKind.SetRealm, realm));
        }

        var cur = current.Realm(realm);
        PlanList(ops, cur?.Kdcs ?? [], desired.Kdcs, KsetupOpKind.DelKdc, KsetupOpKind.AddKdc, realm);
        PlanList(ops, cur?.Kpasswd ?? [], desired.Kpasswd, KsetupOpKind.DelKpasswd, KsetupOpKind.AddKpasswd, realm);

        // Encryption types cannot be read back reliably from /dumpstate [VERIFY T-01]; the command is idempotent.
        ops.Add(new KsetupOp(KsetupOpKind.SetEncTypeAttr, realm, Values: desired.Enctypes));

        if (cur?.RealmFlags != desired.FlagsValue())
        {
            ops.Add(new KsetupOp(KsetupOpKind.SetRealmFlags, realm, Values: desired.RealmFlags));
        }

        var wanted = desired.RealmDomains.Select(d => "." + d.TrimStart('.').ToLowerInvariant()).ToList();
        foreach (var kv in current.HostToRealm)
        {
            if (string.Equals(kv.Value, realm, StringComparison.OrdinalIgnoreCase) && !wanted.Contains(kv.Key, StringComparer.OrdinalIgnoreCase))
            {
                ops.Add(new KsetupOp(KsetupOpKind.DelHostToRealmMap, realm, kv.Key));
            }
        }

        foreach (var w in wanted)
        {
            if (!current.HostToRealm.TryGetValue(w, out var mapped) || !string.Equals(mapped, realm, StringComparison.OrdinalIgnoreCase))
            {
                ops.Add(new KsetupOp(KsetupOpKind.AddHostToRealmMap, realm, w));
            }
        }

        if (current.MapAll)
        {
            ops.Add(new KsetupOp(KsetupOpKind.RemoveMapAll, realm, "*"));
        }

        return ops;
    }

    private static void PlanList(List<KsetupOp> ops, IReadOnlyList<string> current, IReadOnlyList<string> desired,
        KsetupOpKind del, KsetupOpKind add, string realm)
    {
        if (current.SequenceEqual(desired, StringComparer.OrdinalIgnoreCase))
        {
            return;
        }

        // ksetup appends; to obtain the exact order the list is rebuilt.
        foreach (var c in current)
        {
            ops.Add(new KsetupOp(del, realm, c));
        }

        foreach (var d in desired)
        {
            ops.Add(new KsetupOp(add, realm, d));
        }
    }

    public static async Task ExecuteAsync(IKsetup ksetup, IReadOnlyList<KsetupOp> ops, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ksetup);
        ArgumentNullException.ThrowIfNull(ops);
        foreach (var op in ops)
        {
            switch (op.Kind)
            {
                case KsetupOpKind.SetRealm:
                    await ksetup.SetRealmAsync(op.Realm, cancellationToken);
                    break;
                case KsetupOpKind.DelKdc:
                    await ksetup.DelKdcAsync(op.Realm, op.Value!, cancellationToken);
                    break;
                case KsetupOpKind.AddKdc:
                    await ksetup.AddKdcAsync(op.Realm, op.Value!, cancellationToken);
                    break;
                case KsetupOpKind.DelKpasswd:
                    await ksetup.DelKpasswdAsync(op.Realm, op.Value!, cancellationToken);
                    break;
                case KsetupOpKind.AddKpasswd:
                    await ksetup.AddKpasswdAsync(op.Realm, op.Value!, cancellationToken);
                    break;
                case KsetupOpKind.SetEncTypeAttr:
                    await ksetup.SetEncTypeAttrAsync(op.Realm, op.Values!, cancellationToken);
                    break;
                case KsetupOpKind.SetRealmFlags:
                    await ksetup.SetRealmFlagsAsync(op.Realm, op.Values!, cancellationToken);
                    break;
                case KsetupOpKind.DelHostToRealmMap:
                    await ksetup.DelHostToRealmMapAsync(op.Value!, op.Realm, cancellationToken);
                    break;
                case KsetupOpKind.AddHostToRealmMap:
                    await ksetup.AddHostToRealmMapAsync(op.Value!, op.Realm, cancellationToken);
                    break;
                case KsetupOpKind.RemoveMapAll:
                    await ksetup.UnmapUserAsync("*", cancellationToken);
                    break;
                default:
                    throw new InvalidOperationException($"Unknown ksetup op {op.Kind}.");
            }
        }
    }
}

/// <summary>Configures the realm membership and, when asked, the computer password.</summary>
public sealed class RealmConfigurator
{
    private readonly IKsetup _ksetup;

    public RealmConfigurator(IKsetup ksetup)
    {
        _ksetup = ksetup;
    }

    public async Task<IReadOnlyList<KsetupOp>> ApplyAsync(RealmSection realm, SecretString? computerPassword, CancellationToken cancellationToken)
    {
        var current = KsetupDumpStateParser.Parse(await _ksetup.DumpStateAsync(cancellationToken));
        var ops = RealmPlanner.Plan(RealmSpec.From(realm), current);
        await RealmPlanner.ExecuteAsync(_ksetup, ops, cancellationToken);
        if (computerPassword is not null)
        {
            await _ksetup.SetComputerPasswordAsync(computerPassword, cancellationToken);
        }

        return ops;
    }

    public async Task<bool> IsRealmConfiguredAsync(string realm, CancellationToken cancellationToken)
    {
        var current = KsetupDumpStateParser.Parse(await _ksetup.DumpStateAsync(cancellationToken));
        return string.Equals(current.DefaultRealm, realm, StringComparison.OrdinalIgnoreCase) && current.Realm(realm) is not null;
    }

    public async Task RemoveAsync(string realm, IEnumerable<string> mappedPrincipals, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(mappedPrincipals);
        foreach (var p in mappedPrincipals)
        {
            try
            {
                await _ksetup.UnmapUserAsync(p, cancellationToken);
            }
            catch (Abstractions.ToolFailedException)
            {
                // The mapping may already be gone; removing the realm below is what matters.
            }
        }

        var current = KsetupDumpStateParser.Parse(await _ksetup.DumpStateAsync(cancellationToken));
        foreach (var kv in current.HostToRealm.Where(kv => string.Equals(kv.Value, realm, StringComparison.OrdinalIgnoreCase)))
        {
            try
            {
                await _ksetup.DelHostToRealmMapAsync(kv.Key, realm, cancellationToken);
            }
            catch (Abstractions.ToolFailedException)
            {
                // Best effort; /removerealm follows.
            }
        }

        if (current.Realm(realm) is not null || string.Equals(current.DefaultRealm, realm, StringComparison.OrdinalIgnoreCase))
        {
            await _ksetup.RemoveRealmAsync(realm, cancellationToken);
        }
    }
}
