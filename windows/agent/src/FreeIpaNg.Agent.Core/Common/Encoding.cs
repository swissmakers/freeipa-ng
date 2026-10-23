using System.Globalization;
using System.Security.Cryptography;

namespace FreeIpaNg.Agent.Core.Common;

/// <summary>RFC 4648 §5 base64url without padding (JOSE).</summary>
public static class Base64Url
{
    public static string Encode(ReadOnlySpan<byte> data)
        => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Decode(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Contains('=', StringComparison.Ordinal) || value.Contains('+', StringComparison.Ordinal)
            || value.Contains('/', StringComparison.Ordinal))
        {
            throw new FormatException("Not base64url without padding.");
        }

        var s = value.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 0:
                break;
            case 2:
                s += "==";
                break;
            case 3:
                s += "=";
                break;
            default:
                throw new FormatException("Invalid base64url length.");
        }

        return Convert.FromBase64String(s);
    }
}

/// <summary>RFC 3339 UTC timestamps on the wire (design §7.1).</summary>
public static class Rfc3339
{
    public static string Format(DateTimeOffset value)
        => value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    public static DateTimeOffset Parse(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (!DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var result))
        {
            throw new FormatException("Invalid RFC 3339 timestamp.");
        }

        return result;
    }

    public static bool TryParse(string? value, out DateTimeOffset result)
    {
        result = default;
        return value is not null && DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out result);
    }
}

/// <summary>Fingerprint helpers ("sha256:&lt;hex&gt;" pins).</summary>
public static class Fingerprint
{
    /// <summary>
    /// Normalizes a SHA-256 pin given as <c>sha256:&lt;hex&gt;</c>, plain hex, or colon-separated hex,
    /// to 64 lowercase hex characters. Returns <c>null</c> if the input is not a SHA-256 value.
    /// </summary>
    public static string? NormalizeSha256(string? pin)
    {
        if (string.IsNullOrWhiteSpace(pin))
        {
            return null;
        }

        var s = pin.Trim();
        if (s.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
        {
            s = s[7..];
        }

        s = s.Replace(":", string.Empty, StringComparison.Ordinal).Replace(" ", string.Empty, StringComparison.Ordinal);
        if (s.Length != 64)
        {
            return null;
        }

        foreach (var c in s)
        {
            if (!Uri.IsHexDigit(c))
            {
                return null;
            }
        }

        return s.ToLowerInvariant();
    }

    public static string Sha256Hex(ReadOnlySpan<byte> data) => Convert.ToHexStringLower(SHA256.HashData(data));

    public static bool FixedTimeEqualsHex(string a, string b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);
        var ba = System.Text.Encoding.ASCII.GetBytes(a.ToLowerInvariant());
        var bb = System.Text.Encoding.ASCII.GetBytes(b.ToLowerInvariant());
        return ba.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ba, bb);
    }
}
