using System.Text;
using FreeIpaNg.Agent.Core.Common;

namespace FreeIpaNg.Agent.Core.Protocol;

/// <summary>
/// The claims of a compact JWS enrollment token (design §7.3.3), decoded <b>without</b> verifying the
/// signature. Only the server verifies tokens; the agent uses the claims as hints: the home server
/// (<c>srv</c>), the CA pin (<c>ca</c>), the realm and the allowed domains.
/// </summary>
public sealed record EnrollmentTokenClaims
{
    public required string Server { get; init; }

    public string? Issuer { get; init; }

    public required string Realm { get; init; }

    public required string Subject { get; init; }

    public IReadOnlyList<string> Domains { get; init; } = [];

    public string? CaPin { get; init; }

    public DateTimeOffset? Expires { get; init; }

    public string? Jti { get; init; }

    public int MaxUses { get; init; } = 1;

    public const int MaxTokenLength = 8192;

    public static EnrollmentTokenClaims Decode(string compactJws)
    {
        ArgumentNullException.ThrowIfNull(compactJws);
        var token = compactJws.Trim();
        if (token.Length > MaxTokenLength)
        {
            throw new FormatException("Enrollment token is too long.");
        }

        var parts = token.Split('.');
        if (parts.Length != 3 || parts.Any(p => p.Length == 0))
        {
            throw new FormatException("Enrollment token is not a compact JWS.");
        }

        var header = JsonAccess.ParseObject(Base64Url.Decode(parts[0]));
        if (!string.Equals(JsonAccess.OptString(header, "typ"), "fng-enroll+jwt", StringComparison.Ordinal)
            || !string.Equals(JsonAccess.OptString(header, "alg"), "ES256", StringComparison.Ordinal))
        {
            throw new FormatException("Enrollment token has an unexpected header.");
        }

        var payload = JsonAccess.ParseObject(Base64Url.Decode(parts[1]));
        if (!string.Equals(JsonAccess.OptString(payload, "aud"), "fng-winjoin", StringComparison.Ordinal))
        {
            throw new FormatException("Enrollment token has an unexpected audience.");
        }

        var exp = JsonAccess.OptInt(payload, "exp");
        return new EnrollmentTokenClaims
        {
            Server = JsonAccess.RequireString(payload, "srv").ToLowerInvariant(),
            Issuer = JsonAccess.OptString(payload, "iss"),
            Realm = JsonAccess.RequireString(payload, "realm"),
            Subject = JsonAccess.RequireString(payload, "sub").ToLowerInvariant(),
            Domains = JsonAccess.StringList(payload, "dom").Select(d => d.ToLowerInvariant()).ToList(),
            CaPin = JsonAccess.OptString(payload, "ca"),
            Expires = exp is null ? null : DateTimeOffset.FromUnixTimeSeconds(exp.Value),
            Jti = JsonAccess.OptString(payload, "jti"),
            MaxUses = (int)(JsonAccess.OptInt(payload, "max") ?? 1),
        };
    }

    /// <summary>
    /// The domain this host joins: the token's exact subject minus its first label, or, for <c>sub = *</c>,
    /// <paramref name="preferred"/> if it is allowed, or the only allowed domain.
    /// </summary>
    public string? ResolveDomain(string? preferred)
    {
        if (!string.Equals(Subject, "*", StringComparison.Ordinal))
        {
            var dot = Subject.IndexOf('.', StringComparison.Ordinal);
            return dot > 0 ? Subject[(dot + 1)..] : null;
        }

        if (!string.IsNullOrEmpty(preferred) && Domains.Contains(preferred.ToLowerInvariant(), StringComparer.Ordinal))
        {
            return preferred.ToLowerInvariant();
        }

        return Domains.Count == 1 ? Domains[0] : null;
    }

    /// <summary>Checks the FQDN rule of §7.3.3 locally (the server checks it again).</summary>
    public bool AllowsFqdn(string fqdn)
    {
        ArgumentNullException.ThrowIfNull(fqdn);
        var f = fqdn.ToLowerInvariant();
        if (!string.Equals(Subject, "*", StringComparison.Ordinal))
        {
            return string.Equals(Subject, f, StringComparison.Ordinal);
        }

        var dot = f.IndexOf('.', StringComparison.Ordinal);
        if (dot <= 0)
        {
            return false;
        }

        return Domains.Contains(f[(dot + 1)..], StringComparer.Ordinal);
    }

    public override string ToString()
    {
        var sb = new StringBuilder();
        sb.Append("jti=").Append(Jti ?? "?").Append(" srv=").Append(Server).Append(" sub=").Append(Subject);
        return sb.ToString();
    }
}
