using System.Globalization;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;

namespace FreeIpaNg.Agent.Core.Tests.Fakes;

public sealed class FakeLocalAccounts : ILocalAccounts
{
    private int _nextRid = 1001;

    public const string MachineSid = "S-1-5-21-1111111111-2222222222-3333333333";

    public Dictionary<string, LocalAccountInfo> BySid { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, string> Passwords { get; } = new(StringComparer.OrdinalIgnoreCase);

    public bool FailSetPassword { get; set; }

    public FakeLocalAccounts()
    {
        Add("Administrator", MachineSid + "-500", null, "Built-in account for administering the computer/domain", false);
        Add("Guest", MachineSid + "-501", null, "Built-in account for guest access", true);
    }

    public LocalAccountInfo Add(string name, string sid, string? fullName, string? comment, bool disabled)
    {
        var a = new LocalAccountInfo(name, sid, fullName, comment, disabled);
        BySid[sid] = a;
        return a;
    }

    public IReadOnlyList<LocalAccountInfo> List() => BySid.Values.ToList();

    public LocalAccountInfo? FindByName(string name) => BySid.Values.FirstOrDefault(a => string.Equals(a.Name, name, StringComparison.OrdinalIgnoreCase));

    public LocalAccountInfo? FindBySid(string sid) => BySid.TryGetValue(sid, out var a) ? a : null;

    public string Create(string name, string? fullName, string comment, SecretString password)
    {
        if (FindByName(name) is not null)
        {
            throw new InvalidOperationException("NERR_UserExists");
        }

        var sid = MachineSid + "-" + (_nextRid++).ToString(CultureInfo.InvariantCulture);
        Add(name, sid, fullName, comment, false);
        Passwords[sid] = password.Reveal();
        return sid;
    }

    public void Rename(string sid, string newName) => BySid[sid] = BySid[sid] with { Name = newName };

    public void SetDisabled(string sid, bool disabled) => BySid[sid] = BySid[sid] with { Disabled = disabled };

    public void SetFullName(string sid, string? fullName) => BySid[sid] = BySid[sid] with { FullName = fullName };

    public void SetComment(string sid, string comment) => BySid[sid] = BySid[sid] with { Comment = comment };

    public void SetPassword(string sid, SecretString password)
    {
        if (FailSetPassword)
        {
            throw new InvalidOperationException("NERR_PasswordTooShort");
        }

        _ = BySid[sid];
        Passwords[sid] = password.Reveal();
    }

    public void Delete(string sid) => BySid.Remove(sid);

    public LocalAccountInfo GetBuiltinAdministrator() => BySid[MachineSid + "-500"];
}

public sealed class FakeLocalGroups : ILocalGroups
{
    private int _nextRid = 2001;

    public Dictionary<string, LocalGroupInfo> BySid { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, HashSet<string>> Members { get; } = new(StringComparer.OrdinalIgnoreCase);

    public FakeLocalGroups()
    {
        Add("Administrators", WellKnownSids.Administrators, null);
        Add("Users", WellKnownSids.Users, null);
        Add("Remote Desktop Users", "S-1-5-32-555", null);
        Add("Remote Management Users", "S-1-5-32-580", null);
        Members[WellKnownSids.Administrators].Add(FakeLocalAccounts.MachineSid + "-500");
        Members[WellKnownSids.Users].Add(WellKnownSids.AuthenticatedUsers);
        Members[WellKnownSids.Users].Add(WellKnownSids.Interactive);
    }

    public LocalGroupInfo Add(string name, string sid, string? comment)
    {
        var g = new LocalGroupInfo(name, sid, comment);
        BySid[sid] = g;
        Members[sid] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        return g;
    }

    public IReadOnlyList<LocalGroupInfo> List() => BySid.Values.ToList();

    public LocalGroupInfo? FindBySid(string sid) => BySid.TryGetValue(sid, out var g) ? g : null;

    public LocalGroupInfo? FindByName(string name) => BySid.Values.FirstOrDefault(g => string.Equals(g.Name, name, StringComparison.OrdinalIgnoreCase));

    public string Create(string name, string comment)
    {
        var sid = FakeLocalAccounts.MachineSid + "-" + (_nextRid++).ToString(CultureInfo.InvariantCulture);
        Add(name, sid, comment);
        return sid;
    }

    public void Delete(string sid)
    {
        BySid.Remove(sid);
        Members.Remove(sid);
    }

    public IReadOnlyList<string> GetMemberSids(string groupSid) => Members.TryGetValue(groupSid, out var m) ? m.ToList() : [];

    public void AddMember(string groupSid, string memberSid) => Members[groupSid].Add(memberSid);

    public void RemoveMember(string groupSid, string memberSid) => Members[groupSid].Remove(memberSid);
}

/// <summary>The local GPO machine section as a dictionary of (key, name) → value.</summary>
public sealed class FakeRegistryPolicyStore : IRegistryPolicyStore
{
    public Dictionary<(string Key, string Name), RegistryValue> Values { get; } = new(new KeyNameComparer());

    public HashSet<string> Keys { get; } = new(StringComparer.OrdinalIgnoreCase);

    public int Saves { get; private set; }

    public bool FailSave { get; set; }

    public IRegistryPolicySession OpenMachine() => new Session(this);

    public RegistryValue? Get(string key, string name) => Values.TryGetValue((key, name), out var v) ? v : null;

    private sealed class Session : IRegistryPolicySession
    {
        private readonly FakeRegistryPolicyStore _store;

        public Session(FakeRegistryPolicyStore store)
        {
            _store = store;
        }

        public RegistryValue? GetValue(string key, string name) => _store.Get(key, name);

        public IReadOnlyList<string> GetValueNames(string key)
            => _store.Values.Keys.Where(k => string.Equals(k.Key, key, StringComparison.OrdinalIgnoreCase)).Select(k => k.Name).ToList();

        public void SetValue(string key, string name, RegistryValue value)
        {
            _store.Keys.Add(key);
            _store.Values[(key, name)] = value;
        }

        public void DeleteValue(string key, string name) => _store.Values.Remove((key, name));

        public void CreateKey(string key) => _store.Keys.Add(key);

        public bool KeyExists(string key) => _store.Keys.Contains(key);

        public void DeleteKeyIfEmpty(string key)
        {
            if (!_store.Values.Keys.Any(k => string.Equals(k.Key, key, StringComparison.OrdinalIgnoreCase)))
            {
                _store.Keys.Remove(key);
            }
        }

        public void Save()
        {
            if (_store.FailSave)
            {
                throw new InvalidOperationException("IGroupPolicyObject::Save failed");
            }

            _store.Saves++;
        }

        public void Dispose()
        {
        }
    }

    private sealed class KeyNameComparer : IEqualityComparer<(string Key, string Name)>
    {
        public bool Equals((string Key, string Name) x, (string Key, string Name) y)
            => string.Equals(x.Key, y.Key, StringComparison.OrdinalIgnoreCase) && string.Equals(x.Name, y.Name, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string Key, string Name) obj)
            => HashCode.Combine(obj.Key.ToUpperInvariant(), obj.Name.ToUpperInvariant());
    }
}

/// <summary>Live registry for HKLM (sid null) and loaded user hives.</summary>
public sealed class FakeRegistry : IMachineRegistry, IUserHiveWriter
{
    public Dictionary<string, RegistryValue> Values { get; } = new(StringComparer.OrdinalIgnoreCase);

    public HashSet<string> KeysPresent { get; } = new(StringComparer.OrdinalIgnoreCase);

    public HashSet<string> LoadedHives { get; } = new(StringComparer.OrdinalIgnoreCase);

    private static string Root(string? sid) => sid is null ? "HKLM" : "HKU\\" + sid;

    private static string K(string? sid, string key, string name) => Root(sid) + "\\" + key + "|" + name;

    public RegistryValue? Read(string? sid, string key, string name) => Values.TryGetValue(K(sid, key, name), out var v) ? v : null;

    public void Write(string? sid, string key, string name, RegistryValue value)
    {
        KeysPresent.Add(Root(sid) + "\\" + key);
        Values[K(sid, key, name)] = value;
    }

    public bool DeleteValue(string? sid, string key, string name) => Values.Remove(K(sid, key, name));

    public IReadOnlyDictionary<string, RegistryValue> ReadAll(string? sid, string key)
    {
        var prefix = Root(sid) + "\\" + key + "|";
        return Values.Where(kv => kv.Key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            .ToDictionary(kv => kv.Key[prefix.Length..], kv => kv.Value, StringComparer.OrdinalIgnoreCase);
    }

    public bool KeyExists(string? sid, string key) => KeysPresent.Contains(Root(sid) + "\\" + key);

    public void CreateKey(string? sid, string key) => KeysPresent.Add(Root(sid) + "\\" + key);

    public void DeleteKeyTree(string? sid, string key)
    {
        var prefix = Root(sid) + "\\" + key;
        foreach (var k in Values.Keys.Where(k => k.StartsWith(prefix + "|", StringComparison.OrdinalIgnoreCase) || k.StartsWith(prefix + "\\", StringComparison.OrdinalIgnoreCase)).ToList())
        {
            Values.Remove(k);
        }

        KeysPresent.RemoveWhere(k => k.Equals(prefix, StringComparison.OrdinalIgnoreCase) || k.StartsWith(prefix + "\\", StringComparison.OrdinalIgnoreCase));
    }

    public bool IsHiveLoaded(string sid) => LoadedHives.Contains(sid);
}

public sealed class FakeSecurityTemplate : ISecurityTemplate
{
    public Dictionary<(string Section, string Name), string> Current { get; } = new();

    public List<string> Configured { get; } = [];

    public bool Fail { get; set; }

    public Task<string> ExportAsync(CancellationToken cancellationToken)
    {
        var doc = new Policy.InfDocument();
        foreach (var ((s, n), v) in Current)
        {
            doc.Set(s, n, v);
        }

        return Task.FromResult(doc.Write());
    }

    public Task ConfigureAsync(string infText, CancellationToken cancellationToken)
    {
        if (Fail)
        {
            throw new ToolFailedException("secedit /configure", 1, "simulated");
        }

        Configured.Add(infText);
        var doc = Policy.InfDocument.Parse(infText);
        foreach (var section in doc.SectionNames)
        {
            foreach (var (n, v) in doc.Entries(section))
            {
                if (section == "Privilege Rights" && v.Length == 0)
                {
                    Current.Remove((section, n));
                }
                else
                {
                    Current[(section, n)] = v;
                }
            }
        }

        return Task.CompletedTask;
    }
}

public sealed class FakeAuditPolicy : IAuditPolicy
{
    public List<Policy.AuditCsvRow> Rows { get; } =
    [
        new("WS042", "System", "Security System Extension", "{0CCE9211-69AE-11D9-BED3-505054503030}", "No Auditing", string.Empty, "0"),
        new("WS042", "System", "Logon", "{0CCE9215-69AE-11D9-BED3-505054503030}", "Success", string.Empty, "1"),
        new(string.Empty, string.Empty, "Option:CrashOnAuditFail", string.Empty, "Disabled", string.Empty, "0"),
    ];

    public int Restores { get; private set; }

    public Task<string> BackupAsync(CancellationToken cancellationToken) => Task.FromResult(Policy.AuditCsv.Write(Rows));

    public Task RestoreAsync(string csvText, CancellationToken cancellationToken)
    {
        Restores++;
        var rows = Policy.AuditCsv.Parse(csvText);
        Rows.Clear();
        Rows.AddRange(rows);
        return Task.CompletedTask;
    }
}

public sealed class FakeFirewall : IFirewall
{
    public Dictionary<string, FirewallRuleSpec> Rules { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, string> Groups { get; } = new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<FirewallRuleSpec> ListRules(string grouping)
        => Rules.Values.Where(r => Groups.TryGetValue(r.Name, out var g) && g == grouping).ToList();

    public void Upsert(FirewallRuleSpec rule, string grouping)
    {
        Rules[rule.Name] = rule;
        Groups[rule.Name] = grouping;
    }

    public void Remove(string ruleName, string grouping)
    {
        if (Groups.TryGetValue(ruleName, out var g) && g == grouping)
        {
            Rules.Remove(ruleName);
            Groups.Remove(ruleName);
        }
    }
}

public sealed class FakeServiceControl : IServiceControl
{
    public Dictionary<string, ServiceStatus> Services { get; } = new(StringComparer.OrdinalIgnoreCase)
    {
        ["WinRM"] = new("WinRM", ServiceStartMode.Manual, false),
        ["Spooler"] = new("Spooler", ServiceStartMode.Automatic, true),
    };

    public ServiceStatus? Query(string name) => Services.TryGetValue(name, out var s) ? s : null;

    public void SetStartMode(string name, ServiceStartMode mode) => Services[name] = Services[name] with { StartMode = mode };

    public void StartService(string name) => Services[name] = Services[name] with { Running = true };

    public void StopService(string name) => Services[name] = Services[name] with { Running = false };
}

public sealed class FakeCertificateStore : ICertificateStore
{
    public HashSet<(string Store, string Thumbprint)> Certs { get; } = [];

    public bool Contains(string store, string sha1Thumbprint) => Certs.Contains((store, sha1Thumbprint.ToUpperInvariant()));

    public void Add(string store, byte[] certificateDer)
    {
        using var c = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(certificateDer);
        Certs.Add((store, c.Thumbprint.ToUpperInvariant()));
    }

    public void Remove(string store, string sha1Thumbprint) => Certs.Remove((store, sha1Thumbprint.ToUpperInvariant()));
}

public sealed class FakeUserLogonDataStore : IUserLogonDataStore
{
    public Dictionary<string, UserLogonData> Data { get; } = new(StringComparer.OrdinalIgnoreCase);

    public UserLogonData? Load(string sid) => Data.TryGetValue(sid, out var d) ? d with { DriveMaps = [.. d.DriveMaps], RealmDomains = [.. d.RealmDomains] } : null;

    public void Save(string sid, UserLogonData data) => Data[sid] = data;

    public void Delete(string sid) => Data.Remove(sid);

    public IReadOnlyList<string> ListSids() => Data.Keys.ToList();
}

public sealed class FakeBitLocker : IBitLocker
{
    public List<(string Volume, string Drive, string Pid, string Recovery)> Protectors { get; } = [];

    public IReadOnlyList<BitLockerProtector> GetNumericalPasswordProtectors()
        => Protectors.Select(p => new BitLockerProtector(p.Volume, p.Drive, p.Pid, new SecretString(p.Recovery))).ToList();
}

public sealed class FakeScheduledTasks : IScheduledTasks
{
    public Dictionary<string, string> Tasks { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Task CreateOrReplaceAsync(string taskPath, string taskXml, CancellationToken cancellationToken)
    {
        Tasks[taskPath] = taskXml;
        return Task.CompletedTask;
    }

    public Task DeleteAsync(string taskPath, CancellationToken cancellationToken)
    {
        if (!Tasks.Remove(taskPath))
        {
            throw new ToolFailedException("schtasks /Delete", 1, "not found");
        }

        return Task.CompletedTask;
    }
}

public sealed class FakeMsiInstaller : IMsiInstaller
{
    public List<string> Started { get; } = [];

    public Task StartInstallAsync(string msiPath, string logPath, CancellationToken cancellationToken)
    {
        Started.Add(msiPath);
        return Task.CompletedTask;
    }
}

public sealed class FakeCodeSignatureVerifier : ICodeSignatureVerifier
{
    public CodeSignatureResult Result { get; set; } = new(true, new string('a', 64), "CN=freeipa-ng", null);

    public CodeSignatureResult Verify(string filePath) => Result;
}

public sealed class FakeDriveMapper : IDriveMapper
{
    public List<(string Letter, string Unc, bool Persistent)> Maps { get; } = [];

    public void Map(string letter, string unc, bool persistent) => Maps.Add((letter, unc, persistent));
}

public sealed class FakeCurrentUser : ICurrentUser
{
    public string Sid { get; set; } = FakeLocalAccounts.MachineSid + "-1001";

    public string Name { get; set; } = "jdoe";
}
