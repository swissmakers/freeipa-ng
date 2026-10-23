using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace FreeIpaNg.Agent.Core.Transport;

/// <summary>
/// <see cref="SocketsHttpHandler"/>-based transport (design §13.12): TLS 1.2+, custom root trust over the
/// pinned IPA CA bundle plus the host name check, no redirects, no default credentials, a per-cycle cookie
/// container and a 60 s timeout. Revocation checking is off in 5.0 (known gap).
/// </summary>
public sealed class PinnedHttpTransport : IHttpTransport, IDisposable
{
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan DownloadTimeout = TimeSpan.FromMinutes(15);

    private readonly ITrustAnchorSource _anchors;
    private readonly object _gate = new();
    private CookieContainer _cookies = new();
    private HttpClient? _pinned;
    private HttpClient? _systemPlusIpa;

    public PinnedHttpTransport(ITrustAnchorSource anchors)
    {
        _anchors = anchors;
    }

    public void ResetSession()
    {
        lock (_gate)
        {
            _cookies = new CookieContainer();
            _pinned?.Dispose();
            _systemPlusIpa?.Dispose();
            _pinned = null;
            _systemPlusIpa = null;
        }
    }

    public async Task<HttpResponseData> SendAsync(HttpRequestData request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        RequireHttps(request.Uri);
        var client = GetClient(request.Trust);
        using var message = new HttpRequestMessage(request.Method, request.Uri);
        foreach (var kv in request.Headers)
        {
            if (!message.Headers.TryAddWithoutValidation(kv.Key, kv.Value))
            {
                throw new ArgumentException($"Invalid header {kv.Key}.", nameof(request));
            }
        }

        if (request.Body is not null)
        {
            message.Content = new ByteArrayContent(request.Body);
            if (request.ContentType is not null)
            {
                message.Content.Headers.TryAddWithoutValidation("Content-Type", request.ContentType);
            }
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(RequestTimeout);
        try
        {
            using var response = await client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cts.Token);
            var body = await ReadBoundedAsync(response.Content, request.MaxResponseBytes, cts.Token);
            return new HttpResponseData((int)response.StatusCode, CollectHeaders(response), body);
        }
        catch (HttpRequestException ex)
        {
            throw new TransportException($"{request}: {ex.Message}", ex)
            {
                IsCertificateFailure = ex.InnerException is AuthenticationException,
            };
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TransportException($"{request}: timeout", ex);
        }
    }

    public async Task<HttpResponseData> FetchUnvalidatedAsync(Uri uri, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(uri);
        RequireHttps(uri);
        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            ConnectTimeout = TimeSpan.FromSeconds(20),
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,

                // Trust bootstrap only (design §13.4 Trust): the response is used solely if a certificate
                // in it matches the CA pin; nothing else is sent or accepted over this connection.
#pragma warning disable CA5359
                RemoteCertificateValidationCallback = static (_, _, _, _) => true,
#pragma warning restore CA5359
            },
        };
        using var client = new HttpClient(handler, disposeHandler: false) { Timeout = RequestTimeout };
        try
        {
            using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            var body = await ReadBoundedAsync(response.Content, 1024 * 1024, cancellationToken);
            return new HttpResponseData((int)response.StatusCode, CollectHeaders(response), body);
        }
        catch (HttpRequestException ex)
        {
            throw new TransportException($"GET {uri.GetLeftPart(UriPartial.Path)}: {ex.Message}", ex);
        }
    }

    public async Task DownloadToFileAsync(Uri uri, string path, long maxBytes, HttpTrust trust, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(uri);
        RequireHttps(uri);
        var client = GetClient(trust);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(DownloadTimeout);
        try
        {
            using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cts.Token);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new TransportException($"GET {uri.GetLeftPart(UriPartial.Path)}: HTTP {(int)response.StatusCode}");
            }

            await using var input = await response.Content.ReadAsStreamAsync(cts.Token);
            await using var output = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
            var buffer = new byte[81920];
            long total = 0;
            int read;
            while ((read = await input.ReadAsync(buffer, cts.Token)) > 0)
            {
                total += read;
                if (total > maxBytes)
                {
                    throw new TransportException("Download exceeds the size limit.");
                }

                await output.WriteAsync(buffer.AsMemory(0, read), cts.Token);
            }

            await output.FlushAsync(cts.Token);
        }
        catch (HttpRequestException ex)
        {
            throw new TransportException($"GET {uri.GetLeftPart(UriPartial.Path)}: {ex.Message}", ex);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _pinned?.Dispose();
            _systemPlusIpa?.Dispose();
        }
    }

    private static void RequireHttps(Uri uri)
    {
        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Only HTTPS URLs are allowed.", nameof(uri));
        }
    }

    private HttpClient GetClient(HttpTrust trust)
    {
        lock (_gate)
        {
            if (trust == HttpTrust.IpaPinned)
            {
                return _pinned ??= CreateClient(HttpTrust.IpaPinned);
            }

            return _systemPlusIpa ??= CreateClient(HttpTrust.SystemPlusIpa);
        }
    }

    private HttpClient CreateClient(HttpTrust trust)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = true,
            CookieContainer = _cookies,
            ConnectTimeout = TimeSpan.FromSeconds(20),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            AutomaticDecompression = DecompressionMethods.None,
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
                {
                    var host = (sender as SslStream)?.TargetHostName ?? string.Empty;
                    using var leaf = certificate is null ? null : X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                    return PinnedCertificateValidator.Validate(leaf, chain, errors, host, _anchors.GetIpaCaCertificates(), trust, out _);
                },
            },
        };
        return new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    private static Dictionary<string, string> CollectHeaders(HttpResponseMessage response)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in response.Headers)
        {
            headers[h.Key] = string.Join(", ", h.Value);
        }

        foreach (var h in response.Content.Headers)
        {
            headers[h.Key] = string.Join(", ", h.Value);
        }

        return headers;
    }

    private static async Task<byte[]> ReadBoundedAsync(HttpContent content, long max, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength is long len && len > max)
        {
            throw new TransportException("Response exceeds the size limit.");
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken);
        using var ms = new MemoryStream();
        var buffer = new byte[16384];
        int read;
        while ((read = await stream.ReadAsync(buffer, cancellationToken)) > 0)
        {
            if (ms.Length + read > max)
            {
                throw new TransportException("Response exceeds the size limit.");
            }

            ms.Write(buffer, 0, read);
        }

        return ms.ToArray();
    }
}
