using System.Globalization;
using System.Text.Json.Nodes;

namespace FreeIpaNg.Agent.Core.Abstractions;

/// <summary>Registry value types used by policy items (numeric values are the Win32 <c>REG_*</c> constants).</summary>
public enum RegValueKind
{
    None = 0,
    Sz = 1,
    ExpandSz = 2,
    Binary = 3,
    DWord = 4,
    MultiSz = 7,
    QWord = 11,
}

/// <summary>An immutable registry value. Data is <c>string</c>, <c>string[]</c>, <c>uint</c>, <c>ulong</c> or <c>byte[]</c>.</summary>
public sealed class RegistryValue : IEquatable<RegistryValue>
{
    private RegistryValue(RegValueKind kind, object data)
    {
        Kind = kind;
        Data = data;
    }

    public RegValueKind Kind { get; }

    public object Data { get; }

    public static RegistryValue Sz(string s) => new(RegValueKind.Sz, s);

    public static RegistryValue ExpandSz(string s) => new(RegValueKind.ExpandSz, s);

    public static RegistryValue MultiSz(IEnumerable<string> s) => new(RegValueKind.MultiSz, s.ToArray());

    public static RegistryValue DWord(uint v) => new(RegValueKind.DWord, v);

    public static RegistryValue QWord(ulong v) => new(RegValueKind.QWord, v);

    public static RegistryValue Binary(byte[] v) => new(RegValueKind.Binary, v.ToArray());

    public static RegistryValue None() => new(RegValueKind.None, Array.Empty<byte>());

    public string AsString() => (string)Data;

    public string[] AsMultiSz() => (string[])Data;

    public uint AsDWord() => (uint)Data;

    public ulong AsQWord() => (ulong)Data;

    public byte[] AsBinary() => (byte[])Data;

    public bool Equals(RegistryValue? other)
    {
        if (other is null || other.Kind != Kind)
        {
            return false;
        }

        return Kind switch
        {
            RegValueKind.Sz or RegValueKind.ExpandSz => string.Equals(AsString(), other.AsString(), StringComparison.Ordinal),
            RegValueKind.MultiSz => AsMultiSz().SequenceEqual(other.AsMultiSz(), StringComparer.Ordinal),
            RegValueKind.DWord => AsDWord() == other.AsDWord(),
            RegValueKind.QWord => AsQWord() == other.AsQWord(),
            _ => ((byte[])Data).AsSpan().SequenceEqual((byte[])other.Data),
        };
    }

    public override bool Equals(object? obj) => obj is RegistryValue v && Equals(v);

    public override int GetHashCode() => (int)Kind;

    /// <summary>Serializable snapshot form for the ledger.</summary>
    public JsonObject ToJson()
    {
        var o = new JsonObject { ["vtype"] = KindName(Kind) };
        o["data"] = Kind switch
        {
            RegValueKind.Sz or RegValueKind.ExpandSz => JsonValue.Create(AsString()),
            RegValueKind.MultiSz => new JsonArray(AsMultiSz().Select(s => (JsonNode?)JsonValue.Create(s)).ToArray()),
            RegValueKind.DWord => JsonValue.Create((long)AsDWord()),
            RegValueKind.QWord => JsonValue.Create(AsQWord().ToString(CultureInfo.InvariantCulture)),
            _ => JsonValue.Create(Convert.ToBase64String((byte[])Data)),
        };
        return o;
    }

    public static RegistryValue FromJson(JsonObject o)
    {
        ArgumentNullException.ThrowIfNull(o);
        var kind = ParseKind((string?)o["vtype"] ?? "REG_NONE");
        var data = o["data"];
        return kind switch
        {
            RegValueKind.Sz => Sz((string?)data ?? string.Empty),
            RegValueKind.ExpandSz => ExpandSz((string?)data ?? string.Empty),
            RegValueKind.MultiSz => MultiSz(((JsonArray?)data ?? []).Select(n => (string?)n ?? string.Empty)),
            RegValueKind.DWord => DWord((uint)(long)data!),
            RegValueKind.QWord => QWord(ulong.Parse((string)data!, CultureInfo.InvariantCulture)),
            RegValueKind.Binary => Binary(Convert.FromBase64String((string?)data ?? string.Empty)),
            _ => None(),
        };
    }

    public static string KindName(RegValueKind kind) => kind switch
    {
        RegValueKind.Sz => "REG_SZ",
        RegValueKind.ExpandSz => "REG_EXPAND_SZ",
        RegValueKind.MultiSz => "REG_MULTI_SZ",
        RegValueKind.DWord => "REG_DWORD",
        RegValueKind.QWord => "REG_QWORD",
        RegValueKind.Binary => "REG_BINARY",
        _ => "REG_NONE",
    };

    public static RegValueKind ParseKind(string name) => name switch
    {
        "REG_SZ" => RegValueKind.Sz,
        "REG_EXPAND_SZ" => RegValueKind.ExpandSz,
        "REG_MULTI_SZ" => RegValueKind.MultiSz,
        "REG_DWORD" => RegValueKind.DWord,
        "REG_QWORD" => RegValueKind.QWord,
        "REG_BINARY" => RegValueKind.Binary,
        "REG_NONE" => RegValueKind.None,
        _ => throw new FormatException("Unknown registry value type."),
    };

    public override string ToString() => KindName(Kind);
}

/// <summary>
/// The machine section of the local Group Policy object (Registry.pol semantics; design §13.10).
/// Windows: COM <c>IGroupPolicyObject</c> on a dedicated STA thread.
/// </summary>
public interface IRegistryPolicyStore
{
    IRegistryPolicySession OpenMachine();
}

/// <summary>
/// A batch against the local GPO registry. Value names may be Registry.pol special names
/// (<c>**del.x</c>, <c>**delvals.</c>, <c>**DeleteKeys</c>, <c>**soft.x</c>); the registry
/// client-side extension interprets them. <see cref="Save"/> persists the batch once and refreshes policy.
/// </summary>
public interface IRegistryPolicySession : IDisposable
{
    RegistryValue? GetValue(string key, string name);

    IReadOnlyList<string> GetValueNames(string key);

    void SetValue(string key, string name, RegistryValue value);

    void DeleteValue(string key, string name);

    void CreateKey(string key);

    bool KeyExists(string key);

    /// <summary>Removes <paramref name="key"/> from the GPO if it has no values and no subkeys.</summary>
    void DeleteKeyIfEmpty(string key);

    void Save();
}

/// <summary>Live registry access to a root: <c>HKLM</c> or <c>HKU\&lt;SID&gt;</c>.</summary>
public interface IRegistryAccess
{
    RegistryValue? Read(string? sid, string key, string name);

    void Write(string? sid, string key, string name, RegistryValue value);

    bool DeleteValue(string? sid, string key, string name);

    IReadOnlyDictionary<string, RegistryValue> ReadAll(string? sid, string key);

    bool KeyExists(string? sid, string key);

    void CreateKey(string? sid, string key);

    void DeleteKeyTree(string? sid, string key);
}

/// <summary>Live HKLM access (tattoo snapshots of non-policy keys; <c>sid</c> must be null).</summary>
public interface IMachineRegistry : IRegistryAccess
{
}

/// <summary>Per-user registry under <c>HKU\&lt;SID&gt;</c> while the hive is loaded (design §13.10).</summary>
public interface IUserHiveWriter : IRegistryAccess
{
    bool IsHiveLoaded(string sid);
}

/// <summary>Security template export / configure (Windows: <c>secedit.exe</c>).</summary>
public interface ISecurityTemplate
{
    /// <summary><c>secedit /export /areas SECURITYPOLICY USER_RIGHTS</c>; returns the INF text.</summary>
    Task<string> ExportAsync(CancellationToken cancellationToken);

    /// <summary><c>secedit /configure</c> with a fresh database.</summary>
    Task ConfigureAsync(string infText, CancellationToken cancellationToken);
}

/// <summary>Advanced audit policy backup / restore (Windows: <c>auditpol.exe</c>).</summary>
public interface IAuditPolicy
{
    Task<string> BackupAsync(CancellationToken cancellationToken);

    Task RestoreAsync(string csvText, CancellationToken cancellationToken);
}

public sealed record FirewallRuleSpec
{
    public required string Name { get; init; }

    public string? Description { get; init; }

    /// <summary><c>in</c> or <c>out</c>.</summary>
    public required string Direction { get; init; }

    /// <summary><c>allow</c> or <c>block</c>.</summary>
    public required string Action { get; init; }

    /// <summary><c>tcp</c>, <c>udp</c>, <c>icmpv4</c>, <c>icmpv6</c>, <c>any</c>.</summary>
    public required string Protocol { get; init; }

    public string? LocalPorts { get; init; }

    public string? RemotePorts { get; init; }

    public string? LocalAddresses { get; init; }

    public string? RemoteAddresses { get; init; }

    /// <summary>Subset of <c>private</c>, <c>public</c>, <c>domain</c>.</summary>
    public IReadOnlyList<string> Profiles { get; init; } = ["private", "public", "domain"];

    public string? Program { get; init; }

    public string? Service { get; init; }

    public bool Enabled { get; init; } = true;
}

/// <summary>Windows Firewall rules in one grouping (Windows: COM <c>INetFwPolicy2</c>).</summary>
public interface IFirewall
{
    IReadOnlyList<FirewallRuleSpec> ListRules(string grouping);

    void Upsert(FirewallRuleSpec rule, string grouping);

    void Remove(string ruleName, string grouping);
}

public enum ServiceStartMode
{
    Boot,
    System,
    Automatic,
    AutomaticDelayed,
    Manual,
    Disabled,
}

public sealed record ServiceStatus(string Name, ServiceStartMode StartMode, bool Running);

/// <summary>Service start type and state (Windows: SCM).</summary>
public interface IServiceControl
{
    ServiceStatus? Query(string name);

    void SetStartMode(string name, ServiceStartMode mode);

    void StartService(string name);

    void StopService(string name);
}

/// <summary>LocalMachine certificate stores (Windows: <c>X509Store</c>).</summary>
public interface ICertificateStore
{
    bool Contains(string store, string sha1Thumbprint);

    void Add(string store, byte[] certificateDer);

    void Remove(string store, string sha1Thumbprint);
}

/// <summary>Logon data the service prepares for the per-user logon task (<c>users\&lt;SID&gt;.json</c>).</summary>
public sealed record UserLogonData
{
    public int Schema { get; init; } = 1;

    public List<DriveMapEntry> DriveMaps { get; init; } = [];

    public string? HomeDirectory { get; init; }

    public string? HomeDrive { get; init; }

    public string? LogonScript { get; init; }

    public List<string> RealmDomains { get; init; } = [];
}

public sealed record DriveMapEntry(string Letter, string Unc, string? Label, bool Persistent);

public interface IUserLogonDataStore
{
    UserLogonData? Load(string sid);

    void Save(string sid, UserLogonData data);

    void Delete(string sid);

    IReadOnlyList<string> ListSids();
}

/// <summary>User-context drive mapping (Windows: <c>WNetAddConnection2W</c>).</summary>
public interface IDriveMapper
{
    void Map(string letter, string unc, bool persistent);
}

/// <summary>The scheduled task for the per-user logon helper (Windows: <c>schtasks.exe /Create /XML</c>).</summary>
public interface IScheduledTasks
{
    Task CreateOrReplaceAsync(string taskPath, string taskXml, CancellationToken cancellationToken);

    Task DeleteAsync(string taskPath, CancellationToken cancellationToken);
}
