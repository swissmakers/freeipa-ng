using System.Globalization;
using System.Security.Cryptography.X509Certificates;

namespace FreeIpaNg.Agent.Core.Transport;

public enum HttpTrust
{
    /// <summary>Only the pinned IPA CA bundle is a trust anchor (all IPA URLs, design §13.4/§13.12).</summary>
    IpaPinned,

    /// <summary>System roots plus the IPA CA (update downloads from non-IPA hosts, design §13.14).</summary>
    SystemPlusIpa,
}

public sealed record HttpRequestData(HttpMethod Method, Uri Uri)
{
    public IReadOnlyDictionary<string, string> Headers { get; init; } = new Dictionary<string, string>();

    public byte[]? Body { get; init; }

    public string? ContentType { get; init; }

    public long MaxResponseBytes { get; init; } = 8L * 1024 * 1024;

    public HttpTrust Trust { get; init; } = HttpTrust.IpaPinned;

    public override string ToString() => $"{Method} {Uri.GetLeftPart(UriPartial.Path)}";
}

public sealed record HttpResponseData(int StatusCode, IReadOnlyDictionary<string, string> Headers, byte[] Body)
{
    public string? Header(string name)
    {
        foreach (var kv in Headers)
        {
            if (string.Equals(kv.Key, name, StringComparison.OrdinalIgnoreCase))
            {
                return kv.Value;
            }
        }

        return null;
    }

    public DateTimeOffset? Date
    {
        get
        {
            var d = Header("Date");
            return d is not null && DateTimeOffset.TryParse(d, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var v) ? v : null;
        }
    }
}

/// <summary>The request did not complete (connect, TLS, timeout). Always retryable.</summary>
public sealed class TransportException : Exception
{
    public TransportException()
    {
    }

    public TransportException(string message)
        : base(message)
    {
    }

    public TransportException(string message, Exception inner)
        : base(message, inner)
    {
    }

    public bool IsCertificateFailure { get; init; }
}

/// <summary>HTTPS with the pinned IPA CA (design §13.12).</summary>
public interface IHttpTransport
{
    Task<HttpResponseData> SendAsync(HttpRequestData request, CancellationToken cancellationToken);

    /// <summary>
    /// The single unvalidated fetch of the trust bootstrap (<c>/ipa/config/ca.crt</c>, design §13.4 <c>Trust</c>).
    /// The caller MUST validate the result against the pin before using it.
    /// </summary>
    Task<HttpResponseData> FetchUnvalidatedAsync(Uri uri, CancellationToken cancellationToken);

    Task DownloadToFileAsync(Uri uri, string path, long maxBytes, HttpTrust trust, CancellationToken cancellationToken);

    /// <summary>Starts a new cookie session (one per work cycle; reuses <c>ipa_session</c> within it).</summary>
    void ResetSession();
}

/// <summary>Supplies the pinned IPA CA certificates.</summary>
public interface ITrustAnchorSource
{
    IReadOnlyList<X509Certificate2> GetIpaCaCertificates();
}
