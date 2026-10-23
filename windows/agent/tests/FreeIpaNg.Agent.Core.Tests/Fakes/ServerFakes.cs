using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Crypto;
using FreeIpaNg.Agent.Core.Transport;

namespace FreeIpaNg.Agent.Core.Tests.Fakes;

/// <summary>KDC model: principal → password. Sessions produce opaque tokens <c>krb5:&lt;principal&gt;:&lt;spn&gt;</c>.</summary>
public sealed class FakeKerberosClient : IKerberosClient
{
    public Dictionary<string, string> Passwords { get; } = new(StringComparer.OrdinalIgnoreCase);

    public HashSet<string> DownKdcs { get; } = new(StringComparer.OrdinalIgnoreCase);

    public bool AllDown { get; set; }

    public List<(string Principal, string Realm, string Password, IReadOnlyList<string> Kdcs)> Logins { get; } = [];

    public Task<IKerberosSession> LoginAsync(KerberosLogin login, CancellationToken cancellationToken)
    {
        Logins.Add((login.Principal, login.Realm, login.Password.Reveal(), login.Kdcs));
        if (AllDown || login.Kdcs.Count == 0 || login.Kdcs.All(DownKdcs.Contains))
        {
            throw new KerberosAuthenticationException(KerberosErrorKind.KdcUnreachable, -1, "KDC unreachable");
        }

        var key = login.Principal + "@" + login.Realm;
        if (!Passwords.TryGetValue(key, out var pw))
        {
            throw new KerberosAuthenticationException(KerberosErrorKind.PrincipalUnknown, 6, "C_PRINCIPAL_UNKNOWN");
        }

        if (!string.Equals(pw, login.Password.Reveal(), StringComparison.Ordinal))
        {
            throw new KerberosAuthenticationException(KerberosErrorKind.PreauthFailed, 24, "PREAUTH_FAILED");
        }

        return Task.FromResult<IKerberosSession>(new Session(login.Principal, login.Realm));
    }

    private sealed class Session : IKerberosSession
    {
        public Session(string principal, string realm)
        {
            Principal = principal;
            Realm = realm;
            AuthTime = DateTimeOffset.UtcNow;
            EndTime = AuthTime.AddHours(10);
        }

        public string Principal { get; }

        public string Realm { get; }

        public DateTimeOffset AuthTime { get; }

        public DateTimeOffset EndTime { get; }

        public Task<string> GetNegotiateTokenAsync(string servicePrincipal, CancellationToken cancellationToken)
            => Task.FromResult(Convert.ToBase64String(Encoding.UTF8.GetBytes($"krb5:{Principal}@{Realm}:{servicePrincipal}")));

        public void Dispose()
        {
        }
    }
}

/// <summary>Records requests and dispatches them to a handler; can make hosts unreachable.</summary>
public sealed class FakeHttpTransport : IHttpTransport
{
    public Func<HttpRequestData, HttpResponseData>? Handler { get; set; }

    public Func<Uri, HttpResponseData>? Unvalidated { get; set; }

    public Dictionary<string, byte[]> Downloads { get; } = new(StringComparer.Ordinal);

    public List<HttpRequestData> Requests { get; } = [];

    public HashSet<string> DownHosts { get; } = new(StringComparer.OrdinalIgnoreCase);

    public int Resets { get; private set; }

    public Task<HttpResponseData> SendAsync(HttpRequestData request, CancellationToken cancellationToken)
    {
        Requests.Add(request);
        if (DownHosts.Contains(request.Uri.Host))
        {
            throw new TransportException($"{request.Uri.Host} unreachable");
        }

        return Task.FromResult(Handler?.Invoke(request) ?? new HttpResponseData(404, new Dictionary<string, string>(), []));
    }

    public Task<HttpResponseData> FetchUnvalidatedAsync(Uri uri, CancellationToken cancellationToken)
    {
        if (DownHosts.Contains(uri.Host))
        {
            throw new TransportException($"{uri.Host} unreachable");
        }

        return Task.FromResult(Unvalidated?.Invoke(uri) ?? new HttpResponseData(404, new Dictionary<string, string>(), []));
    }

    public Task DownloadToFileAsync(Uri uri, string path, long maxBytes, HttpTrust trust, CancellationToken cancellationToken)
    {
        if (!Downloads.TryGetValue(uri.ToString(), out var bytes))
        {
            throw new TransportException("404");
        }

        File.WriteAllBytes(path, bytes);
        return Task.CompletedTask;
    }

    public void ResetSession() => Resets++;
}

/// <summary>Test PKI: a CA, an attacker CA, and server certificates.</summary>
public static class TestPki
{
    public static X509Certificate2 CreateCa(string cn)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));
    }

    public static X509Certificate2 CreateLeaf(X509Certificate2 ca, string dns, bool serverAuth = true)
        => CreateLeaf(ca, dns, serverAuth ? "1.3.6.1.5.5.7.3.1" : null);

    public static X509Certificate2 CreateLeaf(X509Certificate2 ca, string dns, string? ekuOid)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={dns}", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(dns);
        req.CertificateExtensions.Add(san.Build());
        if (ekuOid is not null)
        {
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(ekuOid)], false));
        }

        var serial = RandomNumberGenerator.GetBytes(8);
        using var caKey = ca.GetECDsaPrivateKey()!;
        var gen = X509SignatureGenerator.CreateForECDsa(caKey);
        var cert = req.Create(ca.SubjectName, gen, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(30), serial);
        return cert.CopyWithPrivateKey(key);
    }

    public static string Pem(params X509Certificate2[] certs) => CaBundle.ToPem(certs);
}

/// <summary>Builds unsigned JWS-shaped enrollment tokens (the agent never verifies signatures).</summary>
public static class TestTokens
{
    public static string Make(string server, string sub, string[] dom, string? caPin, string realm = "CORP.EXAMPLE",
        DateTimeOffset? exp = null, string jti = "2f1c6c1e-6c55-4d6a-9d73-0b3c9c3f6a10")
    {
        var header = new JsonObject { ["alg"] = "ES256", ["typ"] = "fng-enroll+jwt", ["kid"] = "kid1" };
        var payload = new JsonObject
        {
            ["iss"] = $"https://{server}/ipa",
            ["srv"] = server,
            ["aud"] = "fng-winjoin",
            ["jti"] = jti,
            ["iat"] = 1792749600,
            ["nbf"] = 1792749600,
            ["exp"] = (exp ?? DateTimeOffset.UtcNow.AddDays(1)).ToUnixTimeSeconds(),
            ["realm"] = realm,
            ["sub"] = sub,
            ["dom"] = JsonAccess.ToJsonArray(dom),
            ["max"] = 1,
        };
        if (caPin is not null)
        {
            payload["ca"] = "sha256:" + caPin;
        }

        return Base64Url.Encode(CanonicalJson.Serialize(header)) + "." + Base64Url.Encode(CanonicalJson.Serialize(payload)) + "." + Base64Url.Encode("signature"u8);
    }
}

/// <summary>An escrow key pair for tests (P-384) with its RFC 7638 kid.</summary>
public sealed class TestEscrowKey : IDisposable
{
    public TestEscrowKey()
    {
        Key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        var p = Key.ExportParameters(false);
        PublicJwk = EcPublicJwk.ToJson(p);
        Kid = EcPublicJwk.Parse(PublicJwk).Thumbprint();
        PublicJwk["kid"] = Kid;
    }

    public ECDiffieHellman Key { get; }

    public JsonObject PublicJwk { get; }

    public string Kid { get; }

    public void Dispose() => Key.Dispose();
}

/// <summary>Test-only JWE decryptor (the agent itself never decrypts escrow envelopes).</summary>
public static class TestJweDecryptor
{
    public static (JsonObject Header, string Plaintext) Decrypt(string compact, ECDiffieHellman privateKey)
    {
        var parts = compact.Split('.');
        Assert.Equal(5, parts.Length);
        Assert.Equal(string.Empty, parts[1]);
        var header = JsonAccess.ParseObject(Base64Url.Decode(parts[0]));
        Assert.Equal("ECDH-ES", (string?)header["alg"]);
        Assert.Equal("A256GCM", (string?)header["enc"]);
        var epk = (JsonObject)header["epk"]!;
        using var peer = EcPublicJwk.Parse(epk).ToEcdh();
        var z = privateKey.DeriveRawSecretAgreement(peer.PublicKey);
        var cek = ConcatKdf.DeriveKey(z, "A256GCM", 256, [], []);
        var iv = Base64Url.Decode(parts[2]);
        var ct = Base64Url.Decode(parts[3]);
        var tag = Base64Url.Decode(parts[4]);
        var plain = new byte[ct.Length];
        using var gcm = new AesGcm(cek, 16);
        gcm.Decrypt(iv, ct, tag, plain, Encoding.ASCII.GetBytes(parts[0]));
        return (header, Encoding.UTF8.GetString(plain));
    }

    public static ECDiffieHellman ImportPrivate(JsonObject jwk)
    {
        var ecdh = ECDiffieHellman.Create();
        ecdh.ImportParameters(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP384,
            D = Base64Url.Decode((string)jwk["d"]!),
            Q = new ECPoint { X = Base64Url.Decode((string)jwk["x"]!), Y = Base64Url.Decode((string)jwk["y"]!) },
        });
        return ecdh;
    }
}

internal static class Http
{
    public static HttpResponseData Json(JsonNode body, int status = 200, DateTimeOffset? date = null)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["Content-Type"] = "application/json" };
        if (date is not null)
        {
            headers["Date"] = date.Value.ToString("r", CultureInfo.InvariantCulture);
        }

        return new HttpResponseData(status, headers, Encoding.UTF8.GetBytes(body.ToJsonString()));
    }

    public static JsonObject Body(HttpRequestData r) => JsonAccess.ParseObject(r.Body!);
}
