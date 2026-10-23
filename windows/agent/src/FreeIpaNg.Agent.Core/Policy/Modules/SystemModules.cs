using System.Globalization;
using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Transport;

namespace FreeIpaNg.Agent.Core.Policy.Modules;

/// <summary>
/// <c>secedit</c> items (design §13.10): one INF per batch, applied with <c>secedit /configure</c>; snapshots come
/// from <c>secedit /export</c>. A previously absent right is reverted as <c>Name =</c>. <b>[VERIFY T-14]</b>
/// </summary>
public sealed class SeceditModule : IPolicyModule
{
    private readonly ISecurityTemplate _template;
    private readonly IMachineRegistry _live;

    public SeceditModule(ISecurityTemplate template, IMachineRegistry live)
    {
        _template = template;
        _live = live;
    }

    public string Name => "secedit";

    public bool CanHandle(string type, bool userScope) => type == PolicyItemTypes.Secedit && !userScope;

    public async Task<IReadOnlyList<PolicyChangeResult>> ApplyAsync(IReadOnlyList<PolicyApply> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changes);
        var current = InfDocument.Parse(await _template.ExportAsync(cancellationToken));
        var desired = new InfDocument();
        var snaps = new List<(string Key, JsonObject Snapshot)>();
        foreach (var c in changes)
        {
            var section = JsonAccess.RequireString(c.Item, "section");
            var name = JsonAccess.RequireString(c.Item, "name");
            var value = JsonAccess.OptString(c.Item, "value") ?? string.Empty;
            var snapshot = c.Previous ?? (current.Get(section, name) is { } v ? new JsonObject { ["value"] = v } : Snapshots.Absent());
            desired.Set(section, name, value);
            snaps.Add((c.Key, snapshot));
        }

        try
        {
            await _template.ConfigureAsync(desired.Write(), cancellationToken);
            return snaps.Select(s => PolicyChangeResult.Ok(s.Key, s.Snapshot)).ToList();
        }
        catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
        {
            return snaps.Select(s => PolicyChangeResult.Fail(s.Key, "secedit: " + ex.Message, s.Snapshot)).ToList();
        }
    }

    public async Task<IReadOnlyList<PolicyChangeResult>> RevertAsync(IReadOnlyList<PolicyRevert> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changes);
        var doc = new InfDocument();
        var any = false;
        var results = new List<PolicyChangeResult>();
        foreach (var c in changes)
        {
            var section = JsonAccess.RequireString(c.Item, "section");
            var name = JsonAccess.RequireString(c.Item, "name");
            if (c.Previous is not null && !Snapshots.IsAbsent(c.Previous) && c.Previous["value"] is JsonValue pv)
            {
                doc.Set(section, name, pv.GetValue<string>());
                any = true;
                continue;
            }

            switch (section)
            {
                case "Privilege Rights":
                    doc.Set(section, name, string.Empty);
                    any = true;
                    break;
                case "Event Audit":
                    doc.Set(section, name, "0");
                    any = true;
                    break;
                case "Registry Values":
                    var (key, value) = SplitRegistryValue(name);
                    _live.DeleteValue(null, key, value);
                    break;
                default:
                    // System Access settings cannot be "unset"; the configured value stays (documented).
                    break;
            }
        }

        try
        {
            if (any)
            {
                await _template.ConfigureAsync(doc.Write(), cancellationToken);
            }

            results.AddRange(changes.Select(c => PolicyChangeResult.Ok(c.Key, null)));
        }
        catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
        {
            results.AddRange(changes.Select(c => PolicyChangeResult.Fail(c.Key, "secedit: " + ex.Message)));
        }

        return results;
    }

    /// <summary><c>MACHINE\path\value</c> → (<c>path</c>, <c>value</c>).</summary>
    public static (string Key, string Value) SplitRegistryValue(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var path = name.StartsWith(@"MACHINE\", StringComparison.OrdinalIgnoreCase) ? name[8..] : name;
        var idx = path.LastIndexOf('\\');
        return idx < 0 ? (string.Empty, path) : (path[..idx], path[(idx + 1)..]);
    }
}

/// <summary>
/// <c>audit</c> items through <c>auditpol</c> (design §13.10): the original policy is backed up once; every apply
/// restores the <b>full</b> subcategory list with the desired subcategories overridden. <b>[VERIFY T-14]</b>
/// </summary>
public sealed class AuditModule : IPolicyModule
{
    private readonly IAuditPolicy _auditpol;
    private readonly string _originalBackupPath;

    public AuditModule(IAuditPolicy auditpol, string originalBackupPath)
    {
        _auditpol = auditpol;
        _originalBackupPath = originalBackupPath;
    }

    public string Name => "audit";

    public bool CanHandle(string type, bool userScope) => type == PolicyItemTypes.Audit && !userScope;

    public async Task<IReadOnlyList<PolicyChangeResult>> ApplyAsync(IReadOnlyList<PolicyApply> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changes);
        var text = await _auditpol.BackupAsync(cancellationToken);
        if (!File.Exists(_originalBackupPath))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_originalBackupPath)!);
            await File.WriteAllBytesAsync(_originalBackupPath, TextFiles.EncodeUtf8Bom(text), cancellationToken);
        }

        var rows = AuditCsv.Parse(text).ToList();
        var snaps = new List<(string Key, JsonObject Snapshot)>();
        foreach (var c in changes)
        {
            var guid = JsonAccess.RequireString(c.Item, "subcategory").ToUpperInvariant();
            var setting = AuditCsv.SettingValue(JsonAccess.RequireString(c.Item, "setting"));
            var idx = FindRow(rows, guid);
            var snapshot = c.Previous ?? (idx >= 0 ? new JsonObject { ["value"] = rows[idx].SettingValue } : Snapshots.Absent());
            SetRow(rows, idx, guid, JsonAccess.OptString(c.Item, "name") ?? guid, setting);
            snaps.Add((c.Key, snapshot));
        }

        try
        {
            await _auditpol.RestoreAsync(AuditCsv.Write(rows), cancellationToken);
            return snaps.Select(s => PolicyChangeResult.Ok(s.Key, s.Snapshot)).ToList();
        }
        catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
        {
            return snaps.Select(s => PolicyChangeResult.Fail(s.Key, "auditpol: " + ex.Message, s.Snapshot)).ToList();
        }
    }

    public async Task<IReadOnlyList<PolicyChangeResult>> RevertAsync(IReadOnlyList<PolicyRevert> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changes);
        var rows = AuditCsv.Parse(await _auditpol.BackupAsync(cancellationToken)).ToList();
        foreach (var c in changes)
        {
            var guid = JsonAccess.RequireString(c.Item, "subcategory").ToUpperInvariant();
            var previous = c.Previous is not null && c.Previous["value"] is JsonValue v
                ? int.Parse(v.GetValue<string>(), NumberStyles.Integer, CultureInfo.InvariantCulture)
                : 0;
            SetRow(rows, FindRow(rows, guid), guid, JsonAccess.OptString(c.Item, "name") ?? guid, previous);
        }

        try
        {
            await _auditpol.RestoreAsync(AuditCsv.Write(rows), cancellationToken);
            return changes.Select(c => PolicyChangeResult.Ok(c.Key, null)).ToList();
        }
        catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
        {
            return changes.Select(c => PolicyChangeResult.Fail(c.Key, "auditpol: " + ex.Message)).ToList();
        }
    }

    private static int FindRow(List<AuditCsvRow> rows, string guid)
        => rows.FindIndex(r => string.Equals(r.SubcategoryGuid, guid, StringComparison.OrdinalIgnoreCase)
            && string.Equals(r.PolicyTarget, "System", StringComparison.OrdinalIgnoreCase));

    private static void SetRow(List<AuditCsvRow> rows, int idx, string guid, string name, int value)
    {
        var text = AuditCsv.InclusionText(value);
        var v = value.ToString(CultureInfo.InvariantCulture);
        if (idx >= 0)
        {
            rows[idx] = rows[idx] with { InclusionSetting = text, SettingValue = v };
        }
        else
        {
            var machine = rows.Count > 0 ? rows[0].MachineName : string.Empty;
            rows.Add(new AuditCsvRow(machine, "System", name, guid, text, string.Empty, v));
        }
    }
}

/// <summary>Firewall rules <c>FNG &lt;name&gt;</c> in grouping <c>FreeIPA-ng</c> (design §13.10).</summary>
public sealed class FirewallModule : IPolicyModule
{
    public const string Grouping = "FreeIPA-ng";
    public const string Prefix = "FNG ";

    private readonly IFirewall _firewall;

    public FirewallModule(IFirewall firewall)
    {
        _firewall = firewall;
    }

    public string Name => "firewall";

    public bool CanHandle(string type, bool userScope) => type == PolicyItemTypes.Firewall && !userScope;

    public static FirewallRuleSpec ToSpec(JsonObject item)
    {
        ArgumentNullException.ThrowIfNull(item);
        var profiles = JsonAccess.StringList(item, "profiles");
        return new FirewallRuleSpec
        {
            Name = Prefix + JsonAccess.RequireString(item, "name"),
            Description = JsonAccess.OptString(item, "description"),
            Direction = JsonAccess.RequireString(item, "direction"),
            Action = JsonAccess.RequireString(item, "action"),
            Protocol = JsonAccess.OptString(item, "protocol") ?? "any",
            LocalPorts = JsonAccess.OptString(item, "local_ports"),
            RemotePorts = JsonAccess.OptString(item, "remote_ports"),
            LocalAddresses = JsonAccess.OptString(item, "local_addresses"),
            RemoteAddresses = JsonAccess.OptString(item, "remote_addresses"),
            Profiles = profiles.Count > 0 ? profiles : ["private", "public", "domain"],
            Program = JsonAccess.OptString(item, "program"),
            Service = JsonAccess.OptString(item, "service"),
            Enabled = JsonAccess.BoolOr(item, "enabled", true),
        };
    }

    public Task<IReadOnlyList<PolicyChangeResult>> ApplyAsync(IReadOnlyList<PolicyApply> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changes);
        var results = new List<PolicyChangeResult>();
        foreach (var c in changes)
        {
            try
            {
                _firewall.Upsert(ToSpec(c.Item), Grouping);
                results.Add(PolicyChangeResult.Ok(c.Key, c.Previous ?? Snapshots.Absent()));
            }
            catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
            {
                results.Add(PolicyChangeResult.Fail(c.Key, ex.Message, Snapshots.Absent()));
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
                _firewall.Remove(Prefix + JsonAccess.RequireString(c.Item, "name"), Grouping);
                results.Add(PolicyChangeResult.Ok(c.Key, null));
            }
            catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
            {
                results.Add(PolicyChangeResult.Fail(c.Key, ex.Message));
            }
        }

        return Task.FromResult<IReadOnlyList<PolicyChangeResult>>(results);
    }

    /// <summary>Removes rules of the <c>FreeIPA-ng</c> grouping that no desired item names.</summary>
    public Task CleanupAsync(IReadOnlyList<string> desiredKeys, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(desiredKeys);
        var wanted = new HashSet<string>(desiredKeys.Select(k => Prefix + k["fw|".Length..]), StringComparer.OrdinalIgnoreCase);
        foreach (var rule in _firewall.ListRules(Grouping))
        {
            if (!wanted.Contains(rule.Name))
            {
                _firewall.Remove(rule.Name, Grouping);
            }
        }

        return Task.CompletedTask;
    }
}

/// <summary>Service start type and state (design §13.10); the blocklist is enforced again locally.</summary>
public sealed class ServiceModule : IPolicyModule
{
    private readonly IServiceControl _scm;

    public ServiceModule(IServiceControl scm)
    {
        _scm = scm;
    }

    public string Name => "service";

    public bool CanHandle(string type, bool userScope) => type == PolicyItemTypes.Service && !userScope;

    public static ServiceStartMode ParseStart(string start) => start switch
    {
        "automatic" => ServiceStartMode.Automatic,
        "automatic_delayed" => ServiceStartMode.AutomaticDelayed,
        "manual" => ServiceStartMode.Manual,
        "disabled" => ServiceStartMode.Disabled,
        _ => throw new FormatException("invalid start type"),
    };

    public Task<IReadOnlyList<PolicyChangeResult>> ApplyAsync(IReadOnlyList<PolicyApply> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changes);
        var results = new List<PolicyChangeResult>();
        foreach (var c in changes)
        {
            JsonObject? snapshot = c.Previous;
            try
            {
                var name = JsonAccess.RequireString(c.Item, "name");
                if (PolicyItemValidator.BlockedServices.Contains(name))
                {
                    throw new InvalidOperationException("service is on the agent blocklist");
                }

                var status = _scm.Query(name) ?? throw new InvalidOperationException("service is not installed");
                snapshot ??= new JsonObject { ["start"] = status.StartMode.ToString(), ["running"] = status.Running };
                _scm.SetStartMode(name, ParseStart(JsonAccess.RequireString(c.Item, "start")));
                switch (JsonAccess.OptString(c.Item, "state"))
                {
                    case "running" when !status.Running:
                        _scm.StartService(name);
                        break;
                    case "stopped" when status.Running:
                        _scm.StopService(name);
                        break;
                    default:
                        break;
                }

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
                var name = JsonAccess.RequireString(c.Item, "name");
                if (c.Previous?["start"] is JsonValue s && Enum.TryParse<ServiceStartMode>(s.GetValue<string>(), out var mode)
                    && _scm.Query(name) is { } status)
                {
                    if (mode is not (ServiceStartMode.Boot or ServiceStartMode.System))
                    {
                        _scm.SetStartMode(name, mode);
                    }

                    var wasRunning = c.Previous["running"] is JsonValue r && r.GetValue<bool>();
                    var state = JsonAccess.OptString(c.Item, "state");
                    if (state == "stopped" && wasRunning && !status.Running)
                    {
                        _scm.StartService(name);
                    }
                    else if (state == "running" && !wasRunning && status.Running)
                    {
                        _scm.StopService(name);
                    }
                }

                results.Add(PolicyChangeResult.Ok(c.Key, null));
            }
            catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
            {
                results.Add(PolicyChangeResult.Fail(c.Key, ex.Message));
            }
        }

        return Task.FromResult<IReadOnlyList<PolicyChangeResult>>(results);
    }
}

/// <summary>LocalMachine certificate stores; on revert only certificates fng added are removed.</summary>
public sealed class CertificateModule : IPolicyModule
{
    private readonly ICertificateStore _store;

    public CertificateModule(ICertificateStore store)
    {
        _store = store;
    }

    public string Name => "certificate";

    public bool CanHandle(string type, bool userScope) => type == PolicyItemTypes.CertificateTrust && !userScope;

    public Task<IReadOnlyList<PolicyChangeResult>> ApplyAsync(IReadOnlyList<PolicyApply> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changes);
        var results = new List<PolicyChangeResult>();
        foreach (var c in changes)
        {
            JsonObject? snapshot = c.Previous;
            try
            {
                var store = JsonAccess.RequireString(c.Item, "store");
                using var cert = PolicyItemValidator.ParseSingleCertificate(JsonAccess.RequireString(c.Item, "pem"));
                if (store is "Root" or "CA" && !CaBundle.IsCa(cert))
                {
                    throw new InvalidOperationException("Root and CA certificates must be CA certificates");
                }

                var existed = _store.Contains(store, cert.Thumbprint);
                snapshot ??= new JsonObject { ["existed"] = existed, ["thumbprint"] = cert.Thumbprint };
                if (!existed)
                {
                    _store.Add(store, cert.RawData);
                }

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
                var existed = c.Previous?["existed"] is JsonValue e && e.GetValue<bool>();
                if (!existed && c.Previous?["thumbprint"] is JsonValue t)
                {
                    _store.Remove(JsonAccess.RequireString(c.Item, "store"), t.GetValue<string>());
                }

                results.Add(PolicyChangeResult.Ok(c.Key, null));
            }
            catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
            {
                results.Add(PolicyChangeResult.Fail(c.Key, ex.Message));
            }
        }

        return Task.FromResult<IReadOnlyList<PolicyChangeResult>>(results);
    }
}

/// <summary>User drive maps, written to <c>users\&lt;SID&gt;.json</c> for the logon task (design §13.11).</summary>
public sealed class DriveMapModule : IPolicyModule
{
    private readonly IUserLogonDataStore _store;

    public DriveMapModule(IUserLogonDataStore store)
    {
        _store = store;
    }

    public string Name => "drive-map";

    public bool CanHandle(string type, bool userScope) => type == PolicyItemTypes.DriveMap && userScope;

    public Task<IReadOnlyList<PolicyChangeResult>> ApplyAsync(IReadOnlyList<PolicyApply> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changes);
        var results = new List<PolicyChangeResult>();
        foreach (var group in changes.GroupBy(c => c.Sid ?? string.Empty, StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                var data = _store.Load(group.Key) ?? new UserLogonData();
                foreach (var c in group)
                {
                    var letter = JsonAccess.RequireString(c.Item, "letter").ToUpperInvariant();
                    data.DriveMaps.RemoveAll(d => string.Equals(d.Letter, letter, StringComparison.OrdinalIgnoreCase));
                    data.DriveMaps.Add(new DriveMapEntry(letter, JsonAccess.RequireString(c.Item, "unc"),
                        JsonAccess.OptString(c.Item, "label"), JsonAccess.BoolOr(c.Item, "persistent", false)));
                }

                data.DriveMaps.Sort((a, b) => string.CompareOrdinal(a.Letter, b.Letter));
                _store.Save(group.Key, data);
                results.AddRange(group.Select(c => PolicyChangeResult.Ok(c.Key, c.Previous ?? Snapshots.Absent())));
            }
            catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
            {
                results.AddRange(group.Select(c => PolicyChangeResult.Fail(c.Key, ex.Message)));
            }
        }

        return Task.FromResult<IReadOnlyList<PolicyChangeResult>>(results);
    }

    public Task<IReadOnlyList<PolicyChangeResult>> RevertAsync(IReadOnlyList<PolicyRevert> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changes);
        var results = new List<PolicyChangeResult>();
        foreach (var group in changes.GroupBy(c => c.Sid ?? string.Empty, StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                var data = _store.Load(group.Key);
                if (data is not null)
                {
                    foreach (var c in group)
                    {
                        var letter = JsonAccess.RequireString(c.Item, "letter");
                        data.DriveMaps.RemoveAll(d => string.Equals(d.Letter, letter, StringComparison.OrdinalIgnoreCase));
                    }

                    _store.Save(group.Key, data);
                }

                results.AddRange(group.Select(c => PolicyChangeResult.Ok(c.Key, null)));
            }
            catch (Exception ex) when (PolicyEngine.IsModuleException(ex))
            {
                results.AddRange(group.Select(c => PolicyChangeResult.Fail(c.Key, ex.Message)));
            }
        }

        return Task.FromResult<IReadOnlyList<PolicyChangeResult>>(results);
    }
}
