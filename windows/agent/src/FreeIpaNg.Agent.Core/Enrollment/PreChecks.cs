using System.Text;
using System.Text.RegularExpressions;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Transport;

namespace FreeIpaNg.Agent.Core.Enrollment;

public sealed record PreCheckResult(bool Ok, string? Code, string? Message)
{
    public static readonly PreCheckResult Pass = new(true, null, null);

    public static PreCheckResult Fail(string code, string message) => new(false, code, message);
}

/// <summary>Enrollment pre-checks (design §13.4 <c>PreChecks</c>).</summary>
public static partial class PreChecks
{
    public const int MaxClockSkewSeconds = 120;

    public static PreCheckResult Check(SystemFacts facts, string? domain)
    {
        ArgumentNullException.ThrowIfNull(facts);
        if (facts.EditionId.StartsWith("Core", StringComparison.OrdinalIgnoreCase))
        {
            return PreCheckResult.Fail("home-edition", "Windows Home editions are not supported");
        }

        if (facts.IsAdJoined)
        {
            return PreCheckResult.Fail("ad-joined", "the machine is joined to an Active Directory domain");
        }

        if (facts.IsEntraJoined)
        {
            return PreCheckResult.Fail("entra-joined", "the machine is Microsoft Entra joined");
        }

        var firstLabel = facts.DnsHostName.Split('.')[0];
        if (!IsValidNetBiosName(facts.NetBiosName)
            || !string.Equals(facts.NetBiosName, firstLabel.ToUpperInvariant(), StringComparison.Ordinal))
        {
            return PreCheckResult.Fail("netbios-mismatch", "the NetBIOS name must equal the uppercase first DNS label (at most 15 characters)");
        }

        if (string.IsNullOrEmpty(domain) || !IsValidDomain(domain))
        {
            return PreCheckResult.Fail("no-domain", "the IPA DNS domain is unknown; pass DOMAIN or --domain");
        }

        return PreCheckResult.Pass;
    }

    public static PreCheckResult CheckClock(DateTimeOffset local, DateTimeOffset? server)
    {
        if (server is null)
        {
            return PreCheckResult.Pass;
        }

        var skew = (server.Value - local).Duration();
        return skew.TotalSeconds > MaxClockSkewSeconds
            ? PreCheckResult.Fail("clock-skew", $"clock skew {(int)skew.TotalSeconds}s exceeds {MaxClockSkewSeconds}s")
            : PreCheckResult.Pass;
    }

    /// <summary><c>^[A-Z0-9]([A-Z0-9-]{0,13}[A-Z0-9])?$</c>, not all digits (design §4.1 N=2).</summary>
    public static bool IsValidNetBiosName(string name)
        => NetBiosRe().IsMatch(name) && !name.All(char.IsAsciiDigit);

    public static bool IsValidDomain(string domain)
        => domain.Length <= 253 && DomainRe().IsMatch(domain);

    /// <summary>Normalizes <c>https://ipa1.corp.example/ipa</c> or <c>ipa1.corp.example</c> to the host name.</summary>
    public static string NormalizeServer(string server)
    {
        ArgumentNullException.ThrowIfNull(server);
        var s = server.Trim();
        if (s.Contains("://", StringComparison.Ordinal))
        {
            var uri = new Uri(s);
            if (uri.Scheme != Uri.UriSchemeHttps)
            {
                throw new ArgumentException("The enrollment URL must use HTTPS.", nameof(server));
            }

            if (!uri.IsDefaultPort)
            {
                throw new ArgumentException("IPA servers are reached on port 443 only.", nameof(server));
            }

            s = uri.Host;
        }

        s = s.TrimEnd('/').ToLowerInvariant();
        if (!IsValidDomain(s) || !s.Contains('.', StringComparison.Ordinal))
        {
            throw new ArgumentException("Invalid server name.", nameof(server));
        }

        return s;
    }

    [GeneratedRegex("^[A-Z0-9]([A-Z0-9-]{0,13}[A-Z0-9])?$")]
    private static partial Regex NetBiosRe();

    [GeneratedRegex(@"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", RegexOptions.IgnoreCase)]
    private static partial Regex DomainRe();
}

/// <summary>Trust bootstrap (design §13.4 <c>Trust</c>).</summary>
public static class TrustBootstrap
{
    public sealed record Result(bool Ok, string? Code, string? PinnedPem, DateTimeOffset? ServerDate);

    /// <summary>
    /// Fetches <c>/ipa/config/ca.crt</c> once without validation and accepts only the certificate whose SHA-256
    /// equals the pin. Only that certificate becomes the trust anchor: a bundle may contain other
    /// certificates an attacker added, so they are not trusted.
    /// </summary>
    public static async Task<Result> RunAsync(IHttpTransport http, string server, string pin, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(http);
        var response = await http.FetchUnvalidatedAsync(new Uri($"https://{server}/ipa/config/ca.crt"), cancellationToken);
        if (response.StatusCode != 200)
        {
            return new Result(false, "trust-fetch", null, response.Date);
        }

        IReadOnlyList<System.Security.Cryptography.X509Certificates.X509Certificate2> bundle;
        try
        {
            bundle = CaBundle.ParsePem(Encoding.UTF8.GetString(response.Body));
        }
        catch (Exception ex) when (ex is FormatException or System.Security.Cryptography.CryptographicException)
        {
            return new Result(false, "trust-format", null, response.Date);
        }

        var pinned = CaBundle.FindPinned(bundle, pin);
        if (pinned is null)
        {
            return new Result(false, "ca-pin-mismatch", null, response.Date);
        }

        return new Result(true, null, pinned.ExportCertificatePem() + "\n", response.Date);
    }

    /// <summary>Selects the pin: <c>CA_SHA256</c>/<c>--ca-sha256</c> and/or the token's <c>ca</c> claim; both must agree.</summary>
    public static string? SelectPin(string? explicitPin, string? tokenPin, out string? error)
    {
        error = null;
        var a = Fingerprint.NormalizeSha256(explicitPin);
        var b = Fingerprint.NormalizeSha256(tokenPin);
        if (explicitPin is not null && a is null)
        {
            error = "CA_SHA256 is not a SHA-256 value";
            return null;
        }

        if (a is not null && b is not null && !string.Equals(a, b, StringComparison.Ordinal))
        {
            error = "CA_SHA256 and the token's CA pin differ";
            return null;
        }

        var pin = a ?? b;
        if (pin is null)
        {
            error = "no CA pin (CA_SHA256 or a token with a ca claim is required)";
        }

        return pin;
    }
}
