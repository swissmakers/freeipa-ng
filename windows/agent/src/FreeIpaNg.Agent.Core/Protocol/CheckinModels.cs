using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Common;

namespace FreeIpaNg.Agent.Core.Protocol;

/// <summary>The realm data of <c>winjoin</c> and of the <c>wincheckin</c> <c>realm</c> section (design §7.3.6, §7.6.3).</summary>
public sealed record RealmSection
{
    public string? Digest { get; init; }

    public required string Realm { get; init; }

    public required string Domain { get; init; }

    public IReadOnlyList<string> RealmDomains { get; init; } = [];

    public IReadOnlyList<string> Servers { get; init; } = [];

    public IReadOnlyList<string> Kdcs { get; init; } = [];

    public IReadOnlyList<string> Kpasswd { get; init; } = [];

    public string? KdcProxy { get; init; }

    public IReadOnlyList<string> Ntp { get; init; } = [];

    public IReadOnlyList<string> Enctypes { get; init; } = ["aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"];

    public string? DefaultLogonDomain { get; init; }

    public IReadOnlyList<string> RealmFlags { get; init; } = ["tcpsupported"];

    public string? CaChainPem { get; init; }

    public int CheckinInterval { get; init; } = 900;

    public string? NetBiosName { get; init; }

    /// <summary>
    /// The host entry's <c>ipaUniqueID</c> (<c>huid</c> of the escrow envelope header, §10.2). Accepted from
    /// <c>ipauniqueid</c> or <c>host_ipauniqueid</c> (interface request IR-AGENT-1).
    /// </summary>
    public string? HostUniqueId { get; init; }

    public static readonly IReadOnlySet<string> AllowedEnctypes = new HashSet<string>(StringComparer.Ordinal)
    {
        "aes256-cts-hmac-sha1-96",
        "aes128-cts-hmac-sha1-96",
    };

    public static RealmSection Parse(JsonObject o)
    {
        ArgumentNullException.ThrowIfNull(o);
        var enctypes = JsonAccess.StringList(o, "enctypes");
        if (enctypes.Count > 0 && enctypes.Any(e => !AllowedEnctypes.Contains(e)))
        {
            // DW-9: only AES-SHA1 is ever configured on Windows.
            throw new ProtocolException("Realm enctypes outside aes256/aes128-cts-hmac-sha1-96.");
        }

        var interval = (int)(JsonAccess.OptInt(o, "checkin_interval") ?? 900);
        return new RealmSection
        {
            Digest = JsonAccess.OptString(o, "digest"),
            Realm = JsonAccess.RequireString(o, "realm"),
            Domain = JsonAccess.RequireString(o, "domain").ToLowerInvariant(),
            RealmDomains = JsonAccess.StringList(o, "realm_domains").Select(d => d.ToLowerInvariant()).ToList(),
            Servers = JsonAccess.StringList(o, "servers").Select(d => d.ToLowerInvariant()).ToList(),
            Kdcs = JsonAccess.StringList(o, "kdcs").Select(d => d.ToLowerInvariant()).ToList(),
            Kpasswd = JsonAccess.StringList(o, "kpasswd").Select(d => d.ToLowerInvariant()).ToList(),
            KdcProxy = JsonAccess.OptString(o, "kdc_proxy"),
            Ntp = JsonAccess.StringList(o, "ntp"),
            Enctypes = enctypes.Count > 0 ? enctypes : ["aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"],
            DefaultLogonDomain = JsonAccess.OptString(o, "default_logon_domain"),
            RealmFlags = o.ContainsKey("realm_flags") ? JsonAccess.StringList(o, "realm_flags") : ["tcpsupported"],
            CaChainPem = JsonAccess.OptString(o, "ca_chain_pem"),
            CheckinInterval = Math.Clamp(interval, 300, 86400),
            NetBiosName = JsonAccess.OptString(o, "netbios_name"),
            HostUniqueId = JsonAccess.OptString(o, "host_ipauniqueid") ?? JsonAccess.OptString(o, "ipauniqueid"),
        };
    }
}

public sealed record ProvisionedUser
{
    public required string Uid { get; init; }

    public required string LocalName { get; init; }

    public required string Principal { get; init; }

    public string? FullName { get; init; }

    public required string UniqueId { get; init; }

    public bool Disabled { get; init; }

    public string? HomeDirectory { get; init; }

    public string? HomeDrive { get; init; }

    public string? LogonScript { get; init; }

    public string? ProfilePath { get; init; }
}

public sealed record AccountsSection
{
    public required string Digest { get; init; }

    public bool Truncated { get; init; }

    public int GraceDays { get; init; } = 30;

    public IReadOnlyList<ProvisionedUser> Users { get; init; } = [];

    public static AccountsSection Parse(JsonObject o)
    {
        ArgumentNullException.ThrowIfNull(o);
        var users = new List<ProvisionedUser>();
        foreach (var u in JsonAccess.ObjectList(o, "users"))
        {
            users.Add(new ProvisionedUser
            {
                Uid = JsonAccess.RequireString(u, "uid"),
                LocalName = JsonAccess.RequireString(u, "local_name"),
                Principal = JsonAccess.RequireString(u, "principal"),
                FullName = JsonAccess.OptString(u, "cn"),
                UniqueId = JsonAccess.RequireString(u, "ipauniqueid"),
                Disabled = JsonAccess.BoolOr(u, "disabled", false),
                HomeDirectory = JsonAccess.OptString(u, "home_dir"),
                HomeDrive = JsonAccess.OptString(u, "home_drive"),
                LogonScript = JsonAccess.OptString(u, "logon_script"),
                ProfilePath = JsonAccess.OptString(u, "profile_path"),
            });
        }

        return new AccountsSection
        {
            Digest = JsonAccess.RequireString(o, "digest"),
            Truncated = JsonAccess.BoolOr(o, "truncated", false),
            GraceDays = (int)(JsonAccess.OptInt(o, "grace_days") ?? 30),
            Users = users,
        };
    }
}

public sealed record LocalGroupDirective
{
    public required string Map { get; init; }

    public string? Sid { get; init; }

    public string? Name { get; init; }

    public bool Authoritative { get; init; }

    public IReadOnlyList<string> Members { get; init; } = [];
}

public sealed record LocalGroupsSection
{
    public required string Digest { get; init; }

    public IReadOnlyList<LocalGroupDirective> Groups { get; init; } = [];

    public static LocalGroupsSection Parse(JsonObject o)
    {
        ArgumentNullException.ThrowIfNull(o);
        var groups = new List<LocalGroupDirective>();
        foreach (var g in JsonAccess.ObjectList(o, "groups"))
        {
            groups.Add(new LocalGroupDirective
            {
                Map = JsonAccess.RequireString(g, "map"),
                Sid = JsonAccess.OptString(g, "sid"),
                Name = JsonAccess.OptString(g, "name"),
                Authoritative = JsonAccess.BoolOr(g, "authoritative", false),
                Members = JsonAccess.StringList(g, "members"),
            });
        }

        return new LocalGroupsSection { Digest = JsonAccess.RequireString(o, "digest"), Groups = groups };
    }
}

/// <summary>One resultant entry: <c>{"key": …, "policy": …, "item": {…}}</c> (design §8.6).</summary>
public sealed record PolicyEntry(string Key, string Policy, JsonObject Item)
{
    public long? Revision { get; init; }

    public static PolicyEntry Parse(JsonObject o)
    {
        ArgumentNullException.ThrowIfNull(o);
        var item = JsonAccess.RequireObject(o, "item");
        return new PolicyEntry(
            JsonAccess.RequireString(o, "key"),
            JsonAccess.OptString(o, "policy") ?? string.Empty,
            (JsonObject)item.DeepClone())
        {
            Revision = JsonAccess.OptInt(o, "revision"),
        };
    }
}

public sealed record PolicySection
{
    public required string Digest { get; init; }

    public IReadOnlyList<PolicyEntry> Machine { get; init; } = [];

    public IReadOnlyDictionary<string, IReadOnlyList<PolicyEntry>> UserSets { get; init; }
        = new Dictionary<string, IReadOnlyList<PolicyEntry>>();

    public IReadOnlyDictionary<string, string> UserMap { get; init; } = new Dictionary<string, string>();

    public IReadOnlyList<PolicyEntry> ForUser(string uid)
        => UserMap.TryGetValue(uid, out var d) && UserSets.TryGetValue(d, out var set) ? set : [];

    public static PolicySection Parse(JsonObject o)
    {
        ArgumentNullException.ThrowIfNull(o);
        var machine = JsonAccess.ObjectList(o, "machine").Select(PolicyEntry.Parse).ToList();
        var sets = new Dictionary<string, IReadOnlyList<PolicyEntry>>(StringComparer.Ordinal);
        if (JsonAccess.OptObject(o, "user_sets") is { } us)
        {
            foreach (var kv in us)
            {
                var arr = kv.Value as JsonArray ?? throw new ProtocolException("user_sets values must be lists.");
                sets[kv.Key] = arr.Select(n => PolicyEntry.Parse(n as JsonObject
                    ?? throw new ProtocolException("user_sets entries must be objects."))).ToList();
            }
        }

        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        if (JsonAccess.OptObject(o, "user_map") is { } um)
        {
            foreach (var kv in um)
            {
                map[kv.Key] = (string?)kv.Value ?? throw new ProtocolException("user_map values must be digests.");
            }
        }

        return new PolicySection { Digest = JsonAccess.RequireString(o, "digest"), Machine = machine, UserSets = sets, UserMap = map };
    }
}

public sealed record MachinePasswordDirective(int MaxAgeDays, bool RotateNow)
{
    public static MachinePasswordDirective Parse(JsonObject? o)
        => o is null
            ? new MachinePasswordDirective(30, false)
            : new MachinePasswordDirective(
                Math.Clamp((int)(JsonAccess.OptInt(o, "max_age_days") ?? 30), 1, 365),
                JsonAccess.BoolOr(o, "rotate_now", false));
}

public sealed record LapsDirective
{
    public bool Enabled { get; init; }

    /// <summary>Managed account name; <c>null</c> means the RID-500 account.</summary>
    public string? Account { get; init; }

    public int MaxAgeDays { get; init; } = 30;

    public bool RotateNow { get; init; }

    public string? EscrowKid { get; init; }

    public JsonObject? EscrowKey { get; init; }

    public long MaxSeq { get; init; }

    public long AppliedSeq { get; init; }

    public static LapsDirective Parse(JsonObject? o)
    {
        if (o is null)
        {
            return new LapsDirective { Enabled = false };
        }

        return new LapsDirective
        {
            Enabled = JsonAccess.BoolOr(o, "enabled", false),
            Account = JsonAccess.OptString(o, "account"),
            MaxAgeDays = Math.Clamp((int)(JsonAccess.OptInt(o, "max_age_days") ?? 30), 1, 365),
            RotateNow = JsonAccess.BoolOr(o, "rotate_now", false),
            EscrowKid = JsonAccess.OptString(o, "escrow_kid"),
            EscrowKey = JsonAccess.Clone(JsonAccess.OptObject(o, "escrow_key")),
            MaxSeq = JsonAccess.OptInt(o, "max_seq") ?? 0,
            AppliedSeq = JsonAccess.OptInt(o, "applied_seq") ?? 0,
        };
    }
}

public sealed record EscrowedProtector(string Volume, string ProtectorId, string Kid, string? Ts);

public sealed record BitLockerDirective
{
    public bool Escrow { get; init; }

    public string? EscrowKid { get; init; }

    public JsonObject? EscrowKey { get; init; }

    public IReadOnlyList<EscrowedProtector> Escrowed { get; init; } = [];

    public static BitLockerDirective Parse(JsonObject? o)
    {
        if (o is null)
        {
            return new BitLockerDirective { Escrow = false };
        }

        return new BitLockerDirective
        {
            Escrow = JsonAccess.BoolOr(o, "escrow", false),
            EscrowKid = JsonAccess.OptString(o, "escrow_kid"),
            EscrowKey = JsonAccess.Clone(JsonAccess.OptObject(o, "escrow_key")),
            Escrowed = JsonAccess.ObjectList(o, "escrowed").Select(e => new EscrowedProtector(
                JsonAccess.OptString(e, "volume") ?? string.Empty,
                JsonAccess.RequireString(e, "protector_id"),
                JsonAccess.OptString(e, "kid") ?? string.Empty,
                JsonAccess.OptString(e, "ts"))).ToList(),
        };
    }
}

public sealed record AgentUpdateOffer(string Version, string Url, string? Sha256);

public sealed record AgentDirective
{
    public string? MinVersion { get; init; }

    public AgentUpdateOffer? Update { get; init; }

    public bool UpdateRequired { get; init; }

    public static AgentDirective Parse(JsonObject? o)
    {
        if (o is null)
        {
            return new AgentDirective();
        }

        AgentUpdateOffer? offer = null;
        if (JsonAccess.OptObject(o, "update") is { } u)
        {
            offer = new AgentUpdateOffer(JsonAccess.RequireString(u, "version"), JsonAccess.RequireString(u, "url"), JsonAccess.OptString(u, "sha256"));
        }

        return new AgentDirective
        {
            MinVersion = JsonAccess.OptString(o, "min_version"),
            Update = offer,
            UpdateRequired = JsonAccess.BoolOr(o, "update_required", false),
        };
    }
}

/// <summary>A parsed <c>wincheckin</c> response (design §7.6.3).</summary>
public sealed record CheckinResponse
{
    public DateTimeOffset? ServerTime { get; init; }

    public string? Server { get; init; }

    public SectionResult<RealmSection> Realm { get; init; } = SectionResult.Missing<RealmSection>();

    public SectionResult<AccountsSection> Accounts { get; init; } = SectionResult.Missing<AccountsSection>();

    public SectionResult<LocalGroupsSection> LocalGroups { get; init; } = SectionResult.Missing<LocalGroupsSection>();

    public SectionResult<PolicySection> Policy { get; init; } = SectionResult.Missing<PolicySection>();

    /// <summary>Raw sections as received (cached for logon-time and retry use).</summary>
    public JsonObject? RawAccounts { get; init; }

    public JsonObject? RawLocalGroups { get; init; }

    public JsonObject? RawPolicy { get; init; }

    public JsonObject? RawRealm { get; init; }

    public JsonObject? RawLaps { get; init; }

    public JsonObject? RawBitLocker { get; init; }

    public MachinePasswordDirective MachinePassword { get; init; } = new(30, false);

    public LapsDirective Laps { get; init; } = new();

    public BitLockerDirective BitLocker { get; init; } = new();

    public AgentDirective Agent { get; init; } = new();

    public IReadOnlyList<string> Actions { get; init; } = [];

    public static CheckinResponse Parse(JsonObject result)
    {
        ArgumentNullException.ThrowIfNull(result);
        var o = JsonRpcClient.UnwrapResult(result);
        DateTimeOffset? serverTime = null;
        if (Rfc3339.TryParse(JsonAccess.OptString(o, "server_time"), out var st))
        {
            serverTime = st;
        }

        var rawRealm = JsonAccess.OptObject(o, "realm");
        var rawAccounts = JsonAccess.OptObject(o, "accounts");
        var rawGroups = JsonAccess.OptObject(o, "local_groups");
        var rawPolicy = JsonAccess.OptObject(o, "policy");
        return new CheckinResponse
        {
            ServerTime = serverTime,
            Server = JsonAccess.OptString(o, "server"),
            Realm = SectionResult.From<RealmSection>(rawRealm, RealmSection.Parse),
            Accounts = SectionResult.From<AccountsSection>(rawAccounts, AccountsSection.Parse),
            LocalGroups = SectionResult.From<LocalGroupsSection>(rawGroups, LocalGroupsSection.Parse),
            Policy = SectionResult.From<PolicySection>(rawPolicy, PolicySection.Parse),
            RawRealm = JsonAccess.Clone(rawRealm),
            RawAccounts = JsonAccess.Clone(rawAccounts),
            RawLocalGroups = JsonAccess.Clone(rawGroups),
            RawPolicy = JsonAccess.Clone(rawPolicy),
            RawLaps = JsonAccess.Clone(JsonAccess.OptObject(o, "laps")),
            RawBitLocker = JsonAccess.Clone(JsonAccess.OptObject(o, "bitlocker")),
            MachinePassword = MachinePasswordDirective.Parse(JsonAccess.OptObject(o, "machine_password")),
            Laps = LapsDirective.Parse(JsonAccess.OptObject(o, "laps")),
            BitLocker = BitLockerDirective.Parse(JsonAccess.OptObject(o, "bitlocker")),
            Agent = AgentDirective.Parse(JsonAccess.OptObject(o, "agent")),
            Actions = JsonAccess.StringList(o, "actions"),
        };
    }
}

/// <summary>A response section that is present, unchanged (<c>{"digest": d, "unchanged": true}</c>) or missing.</summary>
public sealed record SectionResult<T>(T? Value, string? Digest, bool Unchanged)
    where T : class
{
    public bool HasValue => Value is not null;
}

public static class SectionResult
{
    public static SectionResult<T> Missing<T>()
        where T : class
        => new(null, null, false);

    public static SectionResult<T> From<T>(JsonObject? raw, Func<JsonObject, T> parse)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(parse);
        if (raw is null)
        {
            return Missing<T>();
        }

        if (JsonAccess.BoolOr(raw, "unchanged", false))
        {
            return new SectionResult<T>(null, JsonAccess.OptString(raw, "digest"), true);
        }

        return new SectionResult<T>(parse(raw), JsonAccess.OptString(raw, "digest"), false);
    }
}
