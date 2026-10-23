using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using FreeIpaNg.Agent.Core.Abstractions;
using Kerberos.NET;
using Kerberos.NET.Client;
using Kerberos.NET.Configuration;
using Kerberos.NET.Credentials;
using Kerberos.NET.Crypto;
using Kerberos.NET.Entities;
using Kerberos.NET.Transport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace FreeIpaNg.Agent.Kerberos;

/// <summary>
/// <see cref="IKerberosClient"/> on Kerberos.NET (design §13.12): AES only (aes-sha1 and RFC 8009 aes-sha2;
/// weak crypto off), TCP to the configured KDCs (no DNS discovery, no UDP), then the MS-KKDCP proxy when
/// configured; forwardable TGT; 5 min clock skew. It never uses SSPI, NTLM or Windows default credentials.
/// </summary>
public sealed partial class KerberosNetClient : IKerberosClient
{
    public static readonly IReadOnlyList<EncryptionType> PermittedEnctypes =
    [
        EncryptionType.AES256_CTS_HMAC_SHA1_96,
        EncryptionType.AES128_CTS_HMAC_SHA1_96,
        EncryptionType.AES256_CTS_HMAC_SHA384_192,
        EncryptionType.AES128_CTS_HMAC_SHA256_128,
    ];

    private readonly ILoggerFactory _loggerFactory;
    private readonly Func<KerberosLogin, Krb5Config, IKerberosTransport[]>? _transports;

    public KerberosNetClient()
        : this(NullLoggerFactory.Instance, null)
    {
    }

    /// <param name="loggerFactory">Logger factory (Kerberos.NET logs no key material).</param>
    /// <param name="transports">Transport factory override (tests: an in-process KDC).</param>
    public KerberosNetClient(ILoggerFactory loggerFactory, Func<KerberosLogin, Krb5Config, IKerberosTransport[]>? transports)
    {
        _loggerFactory = loggerFactory;
        _transports = transports;
    }

    /// <summary>
    /// Builds the client configuration as krb5.conf text (Kerberos.NET initializes realm collections only
    /// through its parser). Realm and KDC names are validated first, so nothing can be injected.
    /// </summary>
    public static Krb5Config BuildConfig(KerberosLogin login)
    {
        ArgumentNullException.ThrowIfNull(login);
        if (!RealmRe().IsMatch(login.Realm))
        {
            throw new KerberosAuthenticationException(KerberosErrorKind.Other, -1, "invalid realm name");
        }

        var kdcs = login.Kdcs.Select(k => k.Contains(':', StringComparison.Ordinal) ? k : k + ":88").ToList();
        if (kdcs.Any(k => !KdcRe().IsMatch(k)))
        {
            throw new KerberosAuthenticationException(KerberosErrorKind.Other, -1, "invalid KDC name");
        }

        var sb = new StringBuilder();
        sb.Append("[realms]\n  ").Append(login.Realm).Append(" = {\n");
        foreach (var k in kdcs)
        {
            sb.Append("    kdc = ").Append(k).Append('\n');
        }

        sb.Append("  }\n");
        var config = Krb5Config.Parse(sb.ToString());
        var d = config.Defaults;
        d.DefaultRealm = login.Realm;
        d.DnsLookupKdc = false;
        d.DnsUriLookup = false;
        d.AllowWeakCrypto = false;
        Replace(d.PermittedEncryptionTypes, PermittedEnctypes);
        Replace(d.DefaultTgsEncTypes, PermittedEnctypes);
        Replace(d.DefaultTicketEncTypes, PermittedEnctypes);
        d.Forwardable = true;
        d.Proxiable = false;
        d.KdcDefaultOptions = KdcOptions.Forwardable | KdcOptions.Renewable | KdcOptions.Canonicalize | KdcOptions.RenewableOk;
        d.ClockSkew = TimeSpan.FromMinutes(5);
        d.UdpPreferenceLimit = 1;
        d.DnsCanonicalizeHostname = DnsCanonicalization.False;
        d.RDNS = false;
        return config;
    }

    private static void Replace<T>(ICollection<T> target, IEnumerable<T> values)
    {
        target.Clear();
        foreach (var v in values)
        {
            target.Add(v);
        }
    }

    [GeneratedRegex(@"^[A-Z0-9][A-Z0-9.\-]{0,252}$")]
    private static partial Regex RealmRe();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}:[0-9]{1,5}$")]
    private static partial Regex KdcRe();

    public async Task<IKerberosSession> LoginAsync(KerberosLogin login, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(login);
        if (login.Kdcs.Count == 0 && login.KdcProxyUrl is null)
        {
            throw new KerberosAuthenticationException(KerberosErrorKind.KdcUnreachable, -1, "no KDC configured");
        }

        var config = BuildConfig(login);
        var transports = _transports?.Invoke(login, config) ?? DefaultTransports(login);
        var client = new KerberosClient(config, _loggerFactory, transports)
        {
            CacheInMemory = true,
            CacheServiceTickets = false,
            RenewTickets = false,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            ReceiveTimeout = TimeSpan.FromSeconds(20),
            SendTimeout = TimeSpan.FromSeconds(20),
        };
        try
        {
            var credential = new KerberosPasswordCredential(login.Principal, login.Password.Reveal(), login.Realm);
            var started = DateTimeOffset.UtcNow;
            await client.Authenticate(credential).WaitAsync(TimeSpan.FromSeconds(60), cancellationToken);
            var (auth, end) = TgtTimes(client, login.Realm, started);
            return new KerberosNetSession(client, login.Principal, login.Realm, auth, end);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            client.Dispose();
            throw Map(ex);
        }
    }

    private IKerberosTransport[] DefaultTransports(KerberosLogin login)
    {
        var list = new List<IKerberosTransport> { new TcpKerberosTransport(_loggerFactory) };
        if (login.KdcProxyUrl is not null && Uri.TryCreate(login.KdcProxyUrl, UriKind.Absolute, out var proxy) && proxy.Scheme == Uri.UriSchemeHttps)
        {
            var https = new HttpsKerberosTransport(_loggerFactory);
            https.DomainPaths[login.Realm] = proxy;
            list.Add(https);
        }

        return [.. list];
    }

    private static (DateTimeOffset Auth, DateTimeOffset End) TgtTimes(KerberosClient client, string realm, DateTimeOffset fallbackAuth)
    {
        try
        {
            var entry = client.Cache.GetCacheItem<KerberosClientCacheEntry>($"krbtgt/{realm}");
            if (entry.KdcResponse is not null && entry.EndTime > fallbackAuth)
            {
                return (entry.AuthTime == default ? fallbackAuth : entry.AuthTime, entry.EndTime);
            }
        }
        catch (Exception ex) when (ex is InvalidCastException or KeyNotFoundException or ArgumentException or InvalidOperationException)
        {
            // Fall through to the conservative default.
        }

        // IPA's default ticket lifetime is 24 h; assume a conservative 8 h when the cache does not say.
        return (fallbackAuth, fallbackAuth + TimeSpan.FromHours(8));
    }

    /// <summary>Maps Kerberos.NET and transport failures to <see cref="KerberosAuthenticationException"/>.</summary>
    public static KerberosAuthenticationException Map(Exception ex)
    {
        ArgumentNullException.ThrowIfNull(ex);
        if (ex is KerberosAuthenticationException k)
        {
            return k;
        }

        if (ex is AggregateException agg && agg.InnerExceptions.Count == 1)
        {
            return Map(agg.InnerExceptions[0]);
        }

        if (ex is KerberosTransportException kte && kte.Error is null)
        {
            return new KerberosAuthenticationException(KerberosErrorKind.KdcUnreachable, -1, "KDC unreachable", ex);
        }

        if (ex is KerberosProtocolException kpe && kpe.Error is not null)
        {
            var code = kpe.Error.ErrorCode;
            var kind = code switch
            {
                KerberosErrorCode.KDC_ERR_PREAUTH_FAILED => KerberosErrorKind.PreauthFailed,
                KerberosErrorCode.KRB_AP_ERR_BAD_INTEGRITY => KerberosErrorKind.PreauthFailed,
                KerberosErrorCode.KDC_ERR_C_PRINCIPAL_UNKNOWN => KerberosErrorKind.PrincipalUnknown,
                KerberosErrorCode.KDC_ERR_CLIENT_REVOKED => KerberosErrorKind.ClientRevoked,
                KerberosErrorCode.KDC_ERR_KEY_EXPIRED => KerberosErrorKind.KeyExpired,
                KerberosErrorCode.KRB_AP_ERR_SKEW => KerberosErrorKind.ClockSkew,
                KerberosErrorCode.KDC_ERR_POLICY => KerberosErrorKind.Policy,
                KerberosErrorCode.KDC_ERR_SVC_UNAVAILABLE => KerberosErrorKind.KdcUnreachable,
                _ => KerberosErrorKind.Other,
            };
            return new KerberosAuthenticationException(kind, (int)code, $"KDC error {code}", ex);
        }

        if (ex is SocketException or TimeoutException or IOException or System.Net.Http.HttpRequestException or KerberosTransportException)
        {
            return new KerberosAuthenticationException(KerberosErrorKind.KdcUnreachable, -1, "KDC unreachable: " + ex.GetType().Name, ex);
        }

        if (ex is CryptographicException or System.Security.SecurityException)
        {
            // The AS-REP could not be decrypted with the password-derived key: wrong password.
            return new KerberosAuthenticationException(KerberosErrorKind.PreauthFailed, (int)KerberosErrorCode.KDC_ERR_PREAUTH_FAILED,
                "AS-REP decryption failed", ex);
        }

        return new KerberosAuthenticationException(KerberosErrorKind.Other, -1, "Kerberos failure: " + ex.GetType().Name, ex);
    }
}

/// <summary>A TGT held by a Kerberos.NET client.</summary>
internal sealed class KerberosNetSession : IKerberosSession
{
    private readonly KerberosClient _client;

    public KerberosNetSession(KerberosClient client, string principal, string realm, DateTimeOffset authTime, DateTimeOffset endTime)
    {
        _client = client;
        Principal = principal;
        Realm = realm;
        AuthTime = authTime;
        EndTime = endTime;
    }

    public string Principal { get; }

    public string Realm { get; }

    public DateTimeOffset AuthTime { get; }

    public DateTimeOffset EndTime { get; }

    public async Task<string> GetNegotiateTokenAsync(string servicePrincipal, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(servicePrincipal);
        try
        {
            var context = await _client.GetServiceTicket(new RequestServiceTicket
            {
                ServicePrincipalName = servicePrincipal,
                Realm = Realm,
                KdcOptions = KdcOptions.Forwardable | KdcOptions.Canonicalize,
                ApOptions = default,
                CacheTicket = false,
            }, cancellationToken);
            return Convert.ToBase64String(Spnego.WrapInitialToken(context.ApReq).Span);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw KerberosNetClient.Map(ex);
        }
    }

    public void Dispose() => _client.Dispose();
}
