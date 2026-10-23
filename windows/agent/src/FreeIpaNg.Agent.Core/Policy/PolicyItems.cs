using System.Globalization;
using System.Numerics;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Transport;

namespace FreeIpaNg.Agent.Core.Policy;

/// <summary>Item types of design §8.3.</summary>
public static class PolicyItemTypes
{
    public const string Registry = "registry";
    public const string Secedit = "secedit";
    public const string Audit = "audit";
    public const string Firewall = "firewall";
    public const string Service = "service";
    public const string CertificateTrust = "certificate-trust";
    public const string DriveMap = "drive-map";

    public static readonly IReadOnlySet<string> Supported = new HashSet<string>(StringComparer.Ordinal)
    {
        Registry, Secedit, Audit, Firewall, Service, CertificateTrust, DriveMap,
    };

    /// <summary>Server-side presets; they must arrive expanded.</summary>
    public static readonly IReadOnlySet<string> Presets = new HashSet<string>(StringComparer.Ordinal)
    {
        "browser-sso", "ntlm-restrict", "inactivity-lock",
    };

    /// <summary>Reserved and rejected in 5.0.</summary>
    public static readonly IReadOnlySet<string> Reserved = new HashSet<string>(StringComparer.Ordinal)
    {
        "script", "package", "printer", "admx", "csp",
    };

    public static string KeyPrefix(string type) => type switch
    {
        Registry => "reg|",
        Secedit => "sec|",
        Audit => "aud|",
        Firewall => "fw|",
        Service => "svc|",
        CertificateTrust => "crt|",
        DriveMap => "drv|",
        _ => throw new ArgumentOutOfRangeException(nameof(type)),
    };
}

/// <summary>A validated item ready for a module.</summary>
public sealed record ValidatedItem(string Key, string Type, bool UserScope, JsonObject Item, string Digest);

/// <summary>Agent-side validation of received items (defence in depth; the server validated them already).</summary>
public static partial class PolicyItemValidator
{
    /// <summary>Keys the agent refuses even if they arrive (design §8.3 hard blocklist).</summary>
    public static readonly IReadOnlyList<string> BlockedRegistryPrefixes =
    [
        @"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\",
        @"SOFTWARE\FreeIPA-ng\",
        @"SYSTEM\CurrentControlSet\Services\fng-agent\",
        @"SAM\",
        @"SECURITY\",
    ];

    /// <summary>Services that a <c>service</c> item may never touch (design §8.3).</summary>
    public static readonly IReadOnlySet<string> BlockedServices = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "fng-agent", "EventLog", "RpcSs", "RpcEptMapper", "DcomLaunch", "SamSs", "LSM", "Winmgmt",
    };

    public static readonly IReadOnlySet<string> SeceditSections = new HashSet<string>(StringComparer.Ordinal)
    {
        "System Access", "Event Audit", "Privilege Rights", "Registry Values",
    };

    public static readonly IReadOnlySet<string> CertificateStores = new HashSet<string>(StringComparer.Ordinal)
    {
        "Root", "CA", "TrustedPublisher", "TrustedPeople",
    };

    /// <summary>Strips <c>id</c>, <c>origin</c> and <c>comment</c> and hashes the canonical JSON (§8.6 digest rule).</summary>
    public static string ItemDigest(JsonObject item)
    {
        ArgumentNullException.ThrowIfNull(item);
        var copy = (JsonObject)item.DeepClone();
        copy.Remove("id");
        copy.Remove("origin");
        copy.Remove("comment");
        return CanonicalJson.Digest(copy);
    }

    public static bool TryValidate(string key, JsonObject item, out ValidatedItem? validated, out string? error)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(item);
        validated = null;
        try
        {
            var type = JsonAccess.RequireString(item, "type");
            if (PolicyItemTypes.Reserved.Contains(type))
            {
                error = $"item type '{type}' is not supported in freeipa-ng 5.0";
                return false;
            }

            if (PolicyItemTypes.Presets.Contains(type))
            {
                error = $"preset '{type}' was not expanded by the server";
                return false;
            }

            if (!PolicyItemTypes.Supported.Contains(type))
            {
                error = $"unknown item type '{type}'";
                return false;
            }

            if (!key.StartsWith(PolicyItemTypes.KeyPrefix(type), StringComparison.Ordinal))
            {
                error = "precedence key does not match the item type";
                return false;
            }

            var scope = JsonAccess.OptString(item, "scope") ?? (type == PolicyItemTypes.DriveMap ? "user" : "machine");
            if (scope is not ("machine" or "user"))
            {
                error = "invalid scope";
                return false;
            }

            var user = scope == "user";
            if (user && type is not (PolicyItemTypes.Registry or PolicyItemTypes.DriveMap))
            {
                error = $"type '{type}' is machine-only";
                return false;
            }

            if (!user && type == PolicyItemTypes.DriveMap)
            {
                error = "drive-map is user-only";
                return false;
            }

            error = type switch
            {
                PolicyItemTypes.Registry => ValidateRegistry(item),
                PolicyItemTypes.Secedit => ValidateSecedit(item),
                PolicyItemTypes.Audit => ValidateAudit(item),
                PolicyItemTypes.Firewall => ValidateFirewall(item),
                PolicyItemTypes.Service => ValidateService(item),
                PolicyItemTypes.CertificateTrust => ValidateCertificate(key, item),
                PolicyItemTypes.DriveMap => ValidateDriveMap(item),
                _ => "unknown item type",
            };
            if (error is not null)
            {
                return false;
            }

            validated = new ValidatedItem(key, type, user, item, ItemDigest(item));
            return true;
        }
        catch (Exception ex) when (ex is ProtocolException or FormatException or JsonException or InvalidOperationException
            or System.Security.Cryptography.CryptographicException or ArgumentException)
        {
            error = "invalid item: " + ex.Message;
            return false;
        }
    }

    /// <summary>Normalizes a registry key: collapses <c>\\</c>, rejects leading/trailing separators.</summary>
    public static string NormalizeRegistryKey(string key)
    {
        ArgumentNullException.ThrowIfNull(key);
        var k = key;
        while (k.Contains(@"\\", StringComparison.Ordinal))
        {
            k = k.Replace(@"\\", @"\", StringComparison.Ordinal);
        }

        return k;
    }

    public static string? ValidateRegistryKey(string key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length == 0 || key.Length > 512)
        {
            return "registry key length must be 1..512";
        }

        if (key.StartsWith('\\') || key.EndsWith('\\'))
        {
            return "registry key must not start or end with '\\'";
        }

        if (key.Contains('\0', StringComparison.Ordinal))
        {
            return "registry key contains NUL";
        }

        foreach (var c in key.Split('\\'))
        {
            if (c.Length is 0 or > 255)
            {
                return "registry key component length must be 1..255";
            }
        }

        if (IsBlockedRegistryKey(key))
        {
            return "registry key is on the agent blocklist";
        }

        return null;
    }

    public static bool IsBlockedRegistryKey(string key)
    {
        ArgumentNullException.ThrowIfNull(key);
        var k = key.TrimStart('\\') + "\\";
        foreach (var hivePrefix in new[] { string.Empty, @"MACHINE\", @"HKLM\", @"HKEY_LOCAL_MACHINE\" })
        {
            if (!k.StartsWith(hivePrefix, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            // ControlSetNNN is what CurrentControlSet links to: block it like the server does (§8.3).
            var rest = ControlSetN().Replace(k[hivePrefix.Length..], @"SYSTEM\CurrentControlSet\");
            foreach (var p in BlockedRegistryPrefixes)
            {
                if (rest.StartsWith(p, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    [GeneratedRegex(@"^SYSTEM\\ControlSet\d{3}\\", RegexOptions.IgnoreCase)]
    private static partial Regex ControlSetN();

    private static string? ValidateRegistry(JsonObject item)
    {
        var key = NormalizeRegistryKey(JsonAccess.RequireString(item, "key"));
        var keyError = ValidateRegistryKey(key);
        if (keyError is not null)
        {
            return keyError;
        }

        var action = JsonAccess.RequireString(item, "action");
        if (action is not ("set" or "set_if_absent" or "delete" or "delete_all_values" or "delete_key" or "create_key"))
        {
            return "invalid registry action";
        }

        var name = JsonAccess.OptString(item, "name") ?? string.Empty;
        if (name.Length > 255 || name.Contains('\0', StringComparison.Ordinal))
        {
            return "invalid value name";
        }

        if (name.StartsWith("**", StringComparison.Ordinal))
        {
            return "Registry.pol special names are not allowed in items";
        }

        if (action is "set" or "set_if_absent")
        {
            _ = RegistryItem.ParseValue(item);
        }

        return null;
    }

    private static string? ValidateSecedit(JsonObject item)
    {
        var section = JsonAccess.RequireString(item, "section");
        if (!SeceditSections.Contains(section))
        {
            return "invalid secedit section";
        }

        var name = JsonAccess.RequireString(item, "name");
        if (name.Length == 0 || name.Length > 1024 || name.Contains('=', StringComparison.Ordinal) || name.Any(char.IsControl))
        {
            return "invalid secedit name";
        }

        var value = JsonAccess.OptString(item, "value") ?? string.Empty;
        if (value.Length > 8192 || value.Any(c => c is '\r' or '\n' or '\0'))
        {
            return "invalid secedit value";
        }

        if (section == "Registry Values")
        {
            if (!name.StartsWith(@"MACHINE\", StringComparison.OrdinalIgnoreCase))
            {
                return "Registry Values must start with MACHINE\\";
            }

            if (IsBlockedRegistryKey(name[8..]))
            {
                return "registry key is on the agent blocklist";
            }
        }

        if (section == "System Access" && string.Equals(name, "ClearTextPassword", StringComparison.OrdinalIgnoreCase) && value.Trim() != "0")
        {
            return "ClearTextPassword must be 0";
        }

        return null;
    }

    private static string? ValidateAudit(JsonObject item)
    {
        var guid = JsonAccess.RequireString(item, "subcategory");
        if (!AuditGuid().IsMatch(guid))
        {
            return "invalid audit subcategory GUID";
        }

        var xx = int.Parse(guid.AsSpan(7, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        if (xx is < 0x10 or > 0x4F)
        {
            return "audit subcategory GUID outside the allowed range";
        }

        var setting = JsonAccess.RequireString(item, "setting");
        return setting is "none" or "success" or "failure" or "success_and_failure" ? null : "invalid audit setting";
    }

    private static string? ValidateFirewall(JsonObject item)
    {
        var name = JsonAccess.RequireString(item, "name");
        if (!FirewallName().IsMatch(name))
        {
            return "invalid firewall rule name";
        }

        if (JsonAccess.RequireString(item, "direction") is not ("in" or "out"))
        {
            return "invalid firewall direction";
        }

        if (JsonAccess.RequireString(item, "action") is not ("allow" or "block"))
        {
            return "invalid firewall action";
        }

        var proto = JsonAccess.OptString(item, "protocol") ?? "any";
        if (proto is not ("tcp" or "udp" or "icmpv4" or "icmpv6" or "any"))
        {
            return "invalid firewall protocol";
        }

        foreach (var p in new[] { "local_ports", "remote_ports" })
        {
            var ports = JsonAccess.OptString(item, p);
            if (ports is null)
            {
                continue;
            }

            if (proto is not ("tcp" or "udp"))
            {
                return "ports are only allowed for tcp and udp";
            }

            if (!PortList().IsMatch(ports))
            {
                return "invalid port list";
            }
        }

        foreach (var a in new[] { "local_addresses", "remote_addresses" })
        {
            var addrs = JsonAccess.OptString(item, a);
            if (addrs is not null && !AddressList().IsMatch(addrs))
            {
                return "invalid address list";
            }
        }

        var profiles = JsonAccess.StringList(item, "profiles");
        if (profiles.Any(p => p is not ("private" or "public" or "domain")))
        {
            return "invalid firewall profile";
        }

        var program = JsonAccess.OptString(item, "program");
        if (program is not null && !(program.Length > 3 && char.IsAsciiLetter(program[0]) && program[1] == ':' && program[2] == '\\'))
        {
            return "firewall program must be an absolute path";
        }

        var service = JsonAccess.OptString(item, "service");
        if (service is not null && !ServiceName().IsMatch(service))
        {
            return "invalid firewall service name";
        }

        return null;
    }

    private static string? ValidateService(JsonObject item)
    {
        var name = JsonAccess.RequireString(item, "name");
        if (!ServiceName().IsMatch(name))
        {
            return "invalid service name";
        }

        if (BlockedServices.Contains(name))
        {
            return "service is on the agent blocklist";
        }

        if (JsonAccess.RequireString(item, "start") is not ("automatic" or "automatic_delayed" or "manual" or "disabled"))
        {
            return "invalid service start type";
        }

        var state = JsonAccess.OptString(item, "state");
        return state is null or "running" or "stopped" ? null : "invalid service state";
    }

    private static string? ValidateCertificate(string key, JsonObject item)
    {
        var store = JsonAccess.RequireString(item, "store");
        if (!CertificateStores.Contains(store))
        {
            return "invalid certificate store";
        }

        var pem = JsonAccess.RequireString(item, "pem");
        if (pem.Length > 16 * 1024)
        {
            return "certificate PEM exceeds 16 KiB";
        }

        var certs = CaBundle.ParsePem(pem);
        if (certs.Count != 1)
        {
            return "exactly one certificate is required";
        }

        using var cert = certs[0];
        if (store is "Root" or "CA" && !CaBundle.IsCa(cert))
        {
            return "Root and CA certificates must have basicConstraints CA:TRUE";
        }

        var sha = CaBundle.Sha256(cert);
        if (!key.EndsWith("|" + sha, StringComparison.OrdinalIgnoreCase))
        {
            return "precedence key does not match the certificate digest";
        }

        return null;
    }

    private static string? ValidateDriveMap(JsonObject item)
    {
        var letter = JsonAccess.RequireString(item, "letter").ToUpperInvariant();
        if (letter.Length != 2 || letter[1] != ':' || letter[0] is < 'D' or > 'Z')
        {
            return "drive letter must be D: to Z:";
        }

        var unc = JsonAccess.RequireString(item, "unc");
        return UncPath().IsMatch(unc) ? null : "invalid UNC path";
    }

    public static X509Certificate2 ParseSingleCertificate(string pem) => CaBundle.ParsePem(pem)[0];

    [GeneratedRegex(@"^\{0CCE92[0-9A-Fa-f]{2}-69AE-11D9-BED3-505054503030\}$", RegexOptions.IgnoreCase)]
    private static partial Regex AuditGuid();

    [GeneratedRegex(@"^[A-Za-z0-9 ._-]{1,128}$")]
    private static partial Regex FirewallName();

    [GeneratedRegex(@"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")]
    private static partial Regex PortList();

    [GeneratedRegex(@"^(LocalSubnet|DNS|DHCP|DefaultGateway|[0-9A-Fa-f:.]+(/\d{1,3})?)(,(LocalSubnet|DNS|DHCP|DefaultGateway|[0-9A-Fa-f:.]+(/\d{1,3})?))*$")]
    private static partial Regex AddressList();

    [GeneratedRegex(@"^[A-Za-z0-9_.-]{1,256}$")]
    private static partial Regex ServiceName();

    [GeneratedRegex(@"^\\\\[A-Za-z0-9.-]+\\[^\\/:*?""<>|]+(\\[^\\/:*?""<>|]+)*$")]
    private static partial Regex UncPath();
}

public enum RegistryAction
{
    Set,
    SetIfAbsent,
    Delete,
    DeleteAllValues,
    DeleteKey,
    CreateKey,
}

/// <summary>A parsed <c>registry</c> item.</summary>
public sealed record RegistryItem(bool UserScope, string Key, string Name, RegistryAction Action, RegistryValue? Value)
{
    /// <summary>True for keys under the two Policies prefixes (not tattooing; restricted class).</summary>
    public bool IsPolicyKey => IsPolicyPath(Key);

    public static bool IsPolicyPath(string key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return key.StartsWith(@"SOFTWARE\Policies\", StringComparison.OrdinalIgnoreCase)
            || key.StartsWith(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\", StringComparison.OrdinalIgnoreCase);
    }

    public static RegistryItem Parse(JsonObject item)
    {
        ArgumentNullException.ThrowIfNull(item);
        var user = string.Equals(JsonAccess.OptString(item, "scope"), "user", StringComparison.Ordinal);
        var key = PolicyItemValidator.NormalizeRegistryKey(JsonAccess.RequireString(item, "key"));
        var name = JsonAccess.OptString(item, "name") ?? string.Empty;
        var action = JsonAccess.RequireString(item, "action") switch
        {
            "set" => RegistryAction.Set,
            "set_if_absent" => RegistryAction.SetIfAbsent,
            "delete" => RegistryAction.Delete,
            "delete_all_values" => RegistryAction.DeleteAllValues,
            "delete_key" => RegistryAction.DeleteKey,
            "create_key" => RegistryAction.CreateKey,
            _ => throw new FormatException("invalid registry action"),
        };
        var value = action is RegistryAction.Set or RegistryAction.SetIfAbsent ? ParseValue(item) : null;
        return new RegistryItem(user, key, name, action, value);
    }

    /// <summary>Converts <c>vtype</c>/<c>data</c> (§8.3) into a <see cref="RegistryValue"/>.</summary>
    public static RegistryValue ParseValue(JsonObject item)
    {
        ArgumentNullException.ThrowIfNull(item);
        var vtype = JsonAccess.RequireString(item, "vtype");
        var data = item["data"];
        switch (vtype)
        {
            case "REG_SZ":
                return RegistryValue.Sz(RequireText(data));
            case "REG_EXPAND_SZ":
                return RegistryValue.ExpandSz(RequireText(data));
            case "REG_MULTI_SZ":
            {
                if (data is not JsonArray arr || arr.Count > 256)
                {
                    throw new FormatException("REG_MULTI_SZ data must be a list of at most 256 strings");
                }

                return RegistryValue.MultiSz(arr.Select(RequireText));
            }

            case "REG_DWORD":
                return RegistryValue.DWord((uint)RequireInteger(data, uint.MaxValue));
            case "REG_QWORD":
                return RegistryValue.QWord((ulong)RequireInteger(data, ulong.MaxValue));
            case "REG_BINARY":
            {
                var bytes = Convert.FromBase64String(RequireText(data));
                if (bytes.Length > 64 * 1024)
                {
                    throw new FormatException("REG_BINARY data exceeds 64 KiB");
                }

                return RegistryValue.Binary(bytes);
            }

            default:
                throw new FormatException("invalid vtype");
        }
    }

    private static string RequireText(JsonNode? n)
    {
        if (n is JsonValue v && v.GetValueKind() == JsonValueKind.String)
        {
            var s = v.GetValue<string>();
            if (s.Contains('\0', StringComparison.Ordinal))
            {
                throw new FormatException("string data contains NUL");
            }

            return s;
        }

        throw new FormatException("string data expected");
    }

    private static BigInteger RequireInteger(JsonNode? n, BigInteger max)
    {
        if (n is JsonValue v && v.GetValueKind() == JsonValueKind.Number)
        {
            var raw = v.ToJsonString();
            if (BigInteger.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var b) && b >= 0 && b <= max)
            {
                return b;
            }
        }

        throw new FormatException("integer data out of range");
    }

    /// <summary>Parent key and last component (for <c>delete_key</c> through <c>**DeleteKeys</c>).</summary>
    public (string Parent, string Leaf) SplitKey()
    {
        var idx = Key.LastIndexOf('\\');
        return idx < 0 ? (string.Empty, Key) : (Key[..idx], Key[(idx + 1)..]);
    }
}
