using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using FreeIpaNg.Agent.Core.Common;

namespace FreeIpaNg.Agent.Core.Transport;

/// <summary>PEM bundle parsing and the CA pin check of the trust bootstrap (design §13.4 <c>Trust</c>).</summary>
public static class CaBundle
{
    private const string Begin = "-----BEGIN CERTIFICATE-----";
    private const string End = "-----END CERTIFICATE-----";

    /// <summary>Parses every certificate of a PEM bundle; rejects anything that is not a certificate block.</summary>
    public static IReadOnlyList<X509Certificate2> ParsePem(string pem)
    {
        ArgumentNullException.ThrowIfNull(pem);
        var result = new List<X509Certificate2>();
        var idx = 0;
        while (true)
        {
            var start = pem.IndexOf(Begin, idx, StringComparison.Ordinal);
            if (start < 0)
            {
                break;
            }

            var end = pem.IndexOf(End, start, StringComparison.Ordinal);
            if (end < 0)
            {
                throw new FormatException("Truncated PEM certificate block.");
            }

            var b64 = pem[(start + Begin.Length)..end];
            var der = Convert.FromBase64String(b64.Replace("\r", string.Empty, StringComparison.Ordinal)
                .Replace("\n", string.Empty, StringComparison.Ordinal).Trim());
            result.Add(X509CertificateLoader.LoadCertificate(der));
            idx = end + End.Length;
        }

        if (result.Count == 0)
        {
            throw new FormatException("No certificate in PEM bundle.");
        }

        return result;
    }

    public static string ToPem(IEnumerable<X509Certificate2> certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        var sb = new StringBuilder();
        foreach (var c in certificates)
        {
            sb.Append(c.ExportCertificatePem()).Append('\n');
        }

        return sb.ToString();
    }

    /// <summary>SHA-256 over the DER encoding, lowercase hex.</summary>
    public static string Sha256(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return Fingerprint.Sha256Hex(certificate.RawData);
    }

    /// <summary>
    /// Accepts the bundle only if one of its certificates matches the pin (SHA-256 of the DER) and that
    /// certificate is a CA. Returns the matching certificate.
    /// </summary>
    public static X509Certificate2? FindPinned(IReadOnlyList<X509Certificate2> bundle, string pinHex)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        var pin = Fingerprint.NormalizeSha256(pinHex) ?? throw new ArgumentException("Invalid SHA-256 pin.", nameof(pinHex));
        foreach (var c in bundle)
        {
            if (Fingerprint.FixedTimeEqualsHex(Sha256(c), pin) && IsCa(c))
            {
                return c;
            }
        }

        return null;
    }

    public static bool IsCa(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        foreach (var ext in certificate.Extensions)
        {
            if (ext is X509BasicConstraintsExtension bc)
            {
                return bc.CertificateAuthority;
            }
        }

        return false;
    }
}

/// <summary>Server certificate validation with custom root trust (design §13.12).</summary>
public static class PinnedCertificateValidator
{
    private static readonly Oid ServerAuth = new("1.3.6.1.5.5.7.3.1", "Server Authentication");

    /// <summary>
    /// Validates <paramref name="leaf"/> for <paramref name="host"/>. With <see cref="HttpTrust.IpaPinned"/>
    /// only <paramref name="anchors"/> are trusted. With <see cref="HttpTrust.SystemPlusIpa"/> the platform
    /// verdict is accepted first and the IPA anchors are tried otherwise. Revocation is not checked in 5.0.
    /// </summary>
    public static bool Validate(
        X509Certificate2? leaf,
        X509Chain? presented,
        SslPolicyErrors platformErrors,
        string host,
        IReadOnlyList<X509Certificate2> anchors,
        HttpTrust trust,
        out string? failure)
    {
        ArgumentNullException.ThrowIfNull(anchors);
        failure = null;
        if (leaf is null || platformErrors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
        {
            failure = "no server certificate";
            return false;
        }

        if (!leaf.MatchesHostname(host, allowWildcards: true, allowCommonName: true))
        {
            failure = "server certificate does not match host name";
            return false;
        }

        if (trust == HttpTrust.SystemPlusIpa && platformErrors == SslPolicyErrors.None)
        {
            return true;
        }

        if (anchors.Count == 0)
        {
            failure = "no pinned CA";
            return false;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.ApplicationPolicy.Add(ServerAuth);
        chain.ChainPolicy.DisableCertificateDownloads = true;
        foreach (var a in anchors)
        {
            chain.ChainPolicy.CustomTrustStore.Add(a);
        }

        if (presented is not null)
        {
            foreach (var el in presented.ChainElements)
            {
                if (!el.Certificate.RawDataMemory.Span.SequenceEqual(leaf.RawDataMemory.Span))
                {
                    chain.ChainPolicy.ExtraStore.Add(el.Certificate);
                }
            }
        }

        if (!chain.Build(leaf))
        {
            failure = "chain to the pinned IPA CA failed: "
                + string.Join(", ", chain.ChainStatus.Select(s => s.Status.ToString()));
            return false;
        }

        var root = chain.ChainElements[^1].Certificate;
        if (!anchors.Any(a => a.RawDataMemory.Span.SequenceEqual(root.RawDataMemory.Span)))
        {
            failure = "chain does not end at a pinned IPA CA";
            return false;
        }

        return true;
    }
}
