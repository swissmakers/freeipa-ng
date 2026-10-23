using FreeIpaNg.Agent.Core.Common;

namespace FreeIpaNg.Agent.Core.Abstractions;

public sealed record LocalAccountInfo(string Name, string Sid, string? FullName, string? Comment, bool Disabled);

public sealed record LocalGroupInfo(string Name, string Sid, string? Comment);

/// <summary>Local user CRUD by SID (Windows: <c>NetUserAdd/SetInfo/Del/Enum</c>).</summary>
public interface ILocalAccounts
{
    IReadOnlyList<LocalAccountInfo> List();

    LocalAccountInfo? FindByName(string name);

    LocalAccountInfo? FindBySid(string sid);

    /// <summary>
    /// <c>NetUserAdd</c> level 1 with <c>USER_PRIV_USER</c> and
    /// <c>UF_SCRIPT|UF_NORMAL_ACCOUNT|UF_DONT_EXPIRE_PASSWD|UF_PASSWD_CANT_CHANGE</c>; returns the SID.
    /// </summary>
    string Create(string name, string? fullName, string comment, SecretString password);

    /// <summary>Level 0 rename; keeps SID and profile.</summary>
    void Rename(string sid, string newName);

    void SetDisabled(string sid, bool disabled);

    void SetFullName(string sid, string? fullName);

    void SetComment(string sid, string comment);

    /// <summary><c>NetUserSetInfo</c> level 1003.</summary>
    void SetPassword(string sid, SecretString password);

    void Delete(string sid);

    /// <summary>The built-in RID-500 account (renamed or not).</summary>
    LocalAccountInfo GetBuiltinAdministrator();
}

/// <summary>Local group CRUD by SID (Windows: <c>NetLocalGroup*</c>).</summary>
public interface ILocalGroups
{
    IReadOnlyList<LocalGroupInfo> List();

    LocalGroupInfo? FindBySid(string sid);

    LocalGroupInfo? FindByName(string name);

    /// <summary><c>NetLocalGroupAdd</c>; returns the SID.</summary>
    string Create(string name, string comment);

    void Delete(string sid);

    IReadOnlyList<string> GetMemberSids(string groupSid);

    void AddMember(string groupSid, string memberSid);

    void RemoveMember(string groupSid, string memberSid);
}

/// <summary>Well-known SIDs used by the agent.</summary>
public static class WellKnownSids
{
    public const string Administrators = "S-1-5-32-544";
    public const string Users = "S-1-5-32-545";
    public const string LocalSystem = "S-1-5-18";
    public const string LocalService = "S-1-5-19";
    public const string NetworkService = "S-1-5-20";
    public const string Interactive = "S-1-5-4";
    public const string AuthenticatedUsers = "S-1-5-11";
    public const string Everyone = "S-1-1-0";
    public const string BuiltinPrefix = "S-1-5-32-";

    /// <summary>BUILTIN alias RIDs that a local group map may target (design §12.3).</summary>
    public static readonly IReadOnlySet<int> AllowedBuiltinRids = new HashSet<int>
    {
        544, 545, 547, 551, 555, 556, 558, 559, 562, 569, 573, 578, 579, 580, 583,
    };

    /// <summary>English names of BUILTIN groups; reserved as local user names (design §12.2).</summary>
    public static readonly IReadOnlyList<string> BuiltinGroupNames =
    [
        "Access Control Assistance Operators", "Administrators", "Backup Operators", "Cryptographic Operators",
        "Device Owners", "Distributed COM Users", "Event Log Readers", "Guests", "Hyper-V Administrators",
        "IIS_IUSRS", "Network Configuration Operators", "Performance Log Users", "Performance Monitor Users",
        "Power Users", "Print Operators", "RDS Endpoint Servers", "RDS Management Servers",
        "RDS Remote Access Servers", "Remote Desktop Users", "Remote Management Users", "Replicator",
        "Storage Replica Administrators", "System Managed Accounts Group", "Users", "OpenSSH Users",
        "User Mode Hardware Operators",
    ];

    /// <summary>True for the account SIDs an authoritative map must never remove (design §12.3).</summary>
    public static bool IsProtectedMember(string sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        return sid is LocalSystem or LocalService or NetworkService or Interactive or AuthenticatedUsers or Everyone
            || sid.StartsWith(BuiltinPrefix, StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsRid500(string sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        return sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) && sid.EndsWith("-500", StringComparison.Ordinal);
    }
}
