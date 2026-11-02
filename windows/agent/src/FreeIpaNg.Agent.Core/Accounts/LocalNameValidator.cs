using System.Security.Cryptography;
using System.Text;
using FreeIpaNg.Agent.Core.Abstractions;

namespace FreeIpaNg.Agent.Core.Accounts;

/// <summary>Windows local account name rules and the reserved-name list (design §12.2).</summary>
public static class LocalNameValidator
{
    public const int MaxUserNameLength = 20;
    public const int MaxGroupNameLength = 256;

    private const string InvalidChars = "\"/\\[]:;|=,+*?<>@";

    private static readonly string[] ReservedUserNames =
    [
        "administrator", "guest", "defaultaccount", "wdagutilityaccount", "krbtgt", "system",
    ];

    /// <summary>1-20 characters; none of <c>" / \ [ ] : ; | = , + * ? &lt; &gt; @</c> or control characters;
    /// not ending in <c>.</c>; not only dots and spaces.</summary>
    public static bool IsValidUserName(string? name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > MaxUserNameLength)
        {
            return false;
        }

        return IsValidCommon(name, InvalidChars);
    }

    /// <summary>Custom local group names: ≤ 256 characters; the account-name character rules without <c>@</c>.</summary>
    public static bool IsValidGroupName(string? name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > MaxGroupNameLength)
        {
            return false;
        }

        return IsValidCommon(name, "\"/\\[]:;|=,+*?<>");
    }

    private static bool IsValidCommon(string name, string invalid)
    {
        foreach (var c in name)
        {
            if (char.IsControl(c) || invalid.Contains(c, StringComparison.Ordinal))
            {
                return false;
            }
        }

        if (name.EndsWith('.'))
        {
            return false;
        }

        return name.Any(c => c is not ('.' or ' '));
    }

    /// <summary>Reserved names (case-insensitive): built-in accounts, the LAPS account and BUILTIN group names.</summary>
    public static bool IsReserved(string name, string? lapsAccountName)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (ReservedUserNames.Contains(name, StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrEmpty(lapsAccountName) && string.Equals(name, lapsAccountName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return WellKnownSids.BuiltinGroupNames.Contains(name, StringComparer.OrdinalIgnoreCase);
    }

    public static bool IsAcceptableUserName(string name, string? lapsAccountName)
        => IsValidUserName(name) && !IsReserved(name, lapsAccountName);

    /// <summary>
    /// The server's derivation (§12.2), reproduced for parity tests: <c>uid</c> if valid and not reserved,
    /// otherwise <c>sanitize(uid)[:13] + "-" + base32lower(sha256(ipaUniqueID))[:6]</c>.
    /// </summary>
    public static string Derive(string uid, string uniqueId, string? lapsAccountName)
    {
        ArgumentNullException.ThrowIfNull(uid);
        ArgumentNullException.ThrowIfNull(uniqueId);
        if (IsAcceptableUserName(uid, lapsAccountName))
        {
            return uid;
        }

        var sb = new StringBuilder(uid.Length);
        foreach (var c in uid)
        {
            sb.Append(char.IsControl(c) || InvalidChars.Contains(c, StringComparison.Ordinal) ? '_' : c);
        }

        var prefix = sb.ToString();
        if (prefix.Length > 13)
        {
            prefix = prefix[..13];
        }

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(uniqueId));
        return prefix + "-" + Base32Lower(hash)[..6];
    }

    /// <summary>RFC 4648 base32, lowercase, no padding.</summary>
    public static string Base32Lower(ReadOnlySpan<byte> data)
    {
        const string alphabet = "abcdefghijklmnopqrstuvwxyz234567";
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bits = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                sb.Append(alphabet[(buffer >> (bits - 5)) & 31]);
                bits -= 5;
            }
        }

        if (bits > 0)
        {
            sb.Append(alphabet[(buffer << (5 - bits)) & 31]);
        }

        return sb.ToString();
    }
}
