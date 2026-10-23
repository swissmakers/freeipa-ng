using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Auth;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.Tests.Fakes;
using FreeIpaNg.Agent.Core.Transport;

namespace FreeIpaNg.Agent.Core.Tests;

public class CertificatePinningTests
{
    [Fact]
    public void Only_the_pinned_certificate_of_a_bundle_is_accepted()
    {
        var ipa = TestPki.CreateCa("IPA CA");
        var attacker = TestPki.CreateCa("Attacker CA");
        var bundle = CaBundle.ParsePem(TestPki.Pem(attacker, ipa));
        var pinned = CaBundle.FindPinned(bundle, "sha256:" + CaBundle.Sha256(ipa));
        Assert.NotNull(pinned);
        Assert.Equal(ipa.Thumbprint, pinned!.Thumbprint);
        Assert.Null(CaBundle.FindPinned(CaBundle.ParsePem(TestPki.Pem(attacker)), CaBundle.Sha256(ipa)));
        Assert.Throws<FormatException>(() => CaBundle.ParsePem("not pem"));
    }

    [Fact]
    public void Pinned_validation_accepts_the_ipa_chain_and_rejects_others()
    {
        var ipa = TestPki.CreateCa("IPA CA");
        var other = TestPki.CreateCa("Other CA");
        var good = TestPki.CreateLeaf(ipa, "ipa1.corp.example");
        var foreign = TestPki.CreateLeaf(other, "ipa1.corp.example");
        IReadOnlyList<X509Certificate2> anchors = [ipa];

        Assert.True(PinnedCertificateValidator.Validate(good, null, SslPolicyErrors.RemoteCertificateChainErrors, "ipa1.corp.example", anchors, HttpTrust.IpaPinned, out var f1), f1);
        Assert.False(PinnedCertificateValidator.Validate(foreign, null, SslPolicyErrors.None, "ipa1.corp.example", anchors, HttpTrust.IpaPinned, out _));
        Assert.False(PinnedCertificateValidator.Validate(good, null, SslPolicyErrors.None, "evil.corp.example", anchors, HttpTrust.IpaPinned, out var f3));
        Assert.Contains("host name", f3, StringComparison.Ordinal);
        Assert.False(PinnedCertificateValidator.Validate(null, null, SslPolicyErrors.RemoteCertificateNotAvailable, "ipa1.corp.example", anchors, HttpTrust.IpaPinned, out _));
        Assert.False(PinnedCertificateValidator.Validate(good, null, SslPolicyErrors.None, "ipa1.corp.example", [], HttpTrust.IpaPinned, out _));

        // System trust is never sufficient for IPA URLs; for update downloads it is.
        Assert.True(PinnedCertificateValidator.Validate(foreign, null, SslPolicyErrors.None, "ipa1.corp.example", anchors, HttpTrust.SystemPlusIpa, out _));
        Assert.True(PinnedCertificateValidator.Validate(good, null, SslPolicyErrors.RemoteCertificateChainErrors, "ipa1.corp.example", anchors, HttpTrust.SystemPlusIpa, out _));
    }

    [Fact]
    public void Leaf_eku_must_allow_server_auth()
    {
        var ipa = TestPki.CreateCa("IPA CA");
        var noEku = TestPki.CreateLeaf(ipa, "ipa1.corp.example", serverAuth: false);
        var clientOnly = TestPki.CreateLeaf(ipa, "ipa1.corp.example", "1.3.6.1.5.5.7.3.2");

        // A leaf without any EKU is valid for all purposes; one with only clientAuth is not.
        Assert.True(PinnedCertificateValidator.Validate(noEku, null, SslPolicyErrors.None, "ipa1.corp.example", [ipa], HttpTrust.IpaPinned, out _));
        Assert.False(PinnedCertificateValidator.Validate(clientOnly, null, SslPolicyErrors.None, "ipa1.corp.example", [ipa], HttpTrust.IpaPinned, out _));
    }

    [Fact]
    public async Task Trust_bootstrap_returns_only_the_pinned_pem()
    {
        var ipa = TestPki.CreateCa("IPA CA");
        var attacker = TestPki.CreateCa("Attacker CA");
        var http = new FakeHttpTransport
        {
            Unvalidated = _ => new HttpResponseData(200, new Dictionary<string, string>(), Encoding.UTF8.GetBytes(TestPki.Pem(attacker, ipa))),
        };
        var r = await Enrollment.TrustBootstrap.RunAsync(http, "ipa1.corp.example", CaBundle.Sha256(ipa), CancellationToken.None);
        Assert.True(r.Ok);
        var anchors = CaBundle.ParsePem(r.PinnedPem!);
        Assert.Single(anchors);
        Assert.Equal(ipa.Thumbprint, anchors[0].Thumbprint);
    }

    [Fact]
    public async Task Transport_refuses_plain_http()
    {
        using var t = new PinnedHttpTransport(new StaticAnchors([]));
        await Assert.ThrowsAsync<ArgumentException>(() => t.SendAsync(new HttpRequestData(HttpMethod.Get, new Uri("http://ipa1.corp.example/ipa")), CancellationToken.None));
    }

    private sealed class StaticAnchors(IReadOnlyList<X509Certificate2> certs) : ITrustAnchorSource
    {
        public IReadOnlyList<X509Certificate2> GetIpaCaCertificates() => certs;
    }
}

public class JsonRpcTests
{
    private sealed class FixedAuth : INegotiateAuthenticator
    {
        public int Invalidations { get; private set; }

        public Task<string> GetTokenAsync(string server, CancellationToken cancellationToken) => Task.FromResult("dG9rZW4=");

        public void Invalidate() => Invalidations++;
    }

    [Fact]
    public void Request_envelope_matches_ipa_json_rpc()
    {
        var req = JsonRpcClient.BuildRequest("wincheckin", [], new JsonObject { ["state"] = "operational" });
        Assert.Equal("wincheckin/1", (string?)req["method"]);
        var p = (JsonArray)req["params"]!;
        Assert.Empty((JsonArray)p[0]!);
        Assert.Equal("2.258", (string?)p[1]!["version"]);
        Assert.Equal(0, (int)req["id"]!);
    }

    [Fact]
    public async Task Retries_once_after_401_with_a_fresh_ticket_and_maps_errors()
    {
        var calls = 0;
        var http = new FakeHttpTransport
        {
            Handler = r =>
            {
                calls++;
                Assert.Equal("https://ipa1.corp.example/ipa", r.Headers["Referer"]);
                Assert.Equal("Negotiate dG9rZW4=", r.Headers["Authorization"]);
                return calls == 1
                    ? new HttpResponseData(401, new Dictionary<string, string>(), [])
                    : Http.Json(new JsonObject
                    {
                        ["result"] = null,
                        ["error"] = new JsonObject { ["code"] = 2100, ["name"] = "ACIError", ["message"] = "Insufficient access", ["data"] = new JsonObject { ["info"] = "x" } },
                    });
            },
        };
        var auth = new FixedAuth();
        var ex = await Assert.ThrowsAsync<IpaRpcException>(() => new JsonRpcClient(http).CallAsync("ipa1.corp.example", "wincheckin/1", [], [], auth, CancellationToken.None));
        Assert.Equal(1, auth.Invalidations);
        Assert.Equal(2100, ex.Code);
        Assert.Equal("ACIError", ex.ErrorName);
        Assert.Equal("x", (string?)ex.ErrorData!["info"]);
    }

    [Fact]
    public void Non_200_is_an_http_status_exception()
    {
        var ex = Assert.Throws<HttpStatusException>(() => JsonRpcClient.ParseResponse(new HttpResponseData(503, new Dictionary<string, string>(), [])));
        Assert.True(ex.IsTransient);
    }

    [Fact]
    public void Unwrap_accepts_both_shapes()
    {
        var inner = new JsonObject { ["kvno"] = 2 };
        Assert.Equal(2, (int)JsonRpcClient.UnwrapResult(new JsonObject { ["result"] = inner })["kvno"]!);
        Assert.Equal(3, (int)JsonRpcClient.UnwrapResult(new JsonObject { ["kvno"] = 3 })["kvno"]!);
    }

    [Fact]
    public void Session_request_and_error_parsing()
    {
        using var otp = new SecretString("123456");
        var p = new WinJoinParams
        {
            Fqdn = "ws042.corp.example",
            NetBiosName = "WS042",
            DeviceId = "D",
            OsVersion = "Windows 11",
            OsBuild = "10.0.26100.1",
            Edition = "Enterprise",
            Arch = "x64",
            AgentVersion = "1.0.0",
            MacAddresses = Enumerable.Range(0, 20).Select(i => "AA:BB:CC:DD:EE:" + i.ToString("X2", System.Globalization.CultureInfo.InvariantCulture)).ToList(),
        };
        var body = WinJoinClient.BuildSessionRequest(WinJoinCredentialKind.Otp, otp, p);
        Assert.Equal("otp", (string?)body["auth"]!["type"]);
        Assert.Equal("123456", (string?)body["auth"]!["otp"]);
        Assert.Equal("2.258", (string?)body["version"]);
        Assert.Equal(16, ((JsonArray)body["params"]!["macaddress"]!).Count);
        Assert.Null(body["params"]!["machine_password"]);

        var wrong = Assert.Throws<WinJoinException>(() => WinJoinClient.ParseSessionResponse(Http.Json(new JsonObject
        {
            ["result"] = null,
            ["error"] = new JsonObject { ["code"] = 1, ["name"] = "TokenWrongServer", ["message"] = "m", ["data"] = new JsonObject { ["server"] = "ipa2.corp.example" } },
        })));
        Assert.Equal("ipa2.corp.example", wrong.HomeServer);
        Assert.Equal(WinJoinException.Forbidden, Assert.Throws<WinJoinException>(() => WinJoinClient.ParseSessionResponse(new HttpResponseData(403, new Dictionary<string, string>(), []))).ErrorName);
        Assert.Equal(WinJoinException.BadRequest, Assert.Throws<WinJoinException>(() => WinJoinClient.ParseSessionResponse(new HttpResponseData(400, new Dictionary<string, string>(), []))).ErrorName);
        Assert.True(Assert.Throws<WinJoinException>(() => WinJoinClient.ParseSessionResponse(Http.Json(new JsonObject
        {
            ["error"] = new JsonObject { ["name"] = "TokenConsumed", ["message"] = "m" },
        }))).CredentialConsumed);
    }

    [Fact]
    public void Checkin_response_sections_parse_including_unchanged()
    {
        var o = new JsonObject
        {
            ["result"] = new JsonObject
            {
                ["server_time"] = "2026-10-23T10:00:00Z",
                ["realm"] = new JsonObject { ["digest"] = "sha256:r", ["unchanged"] = true },
                ["accounts"] = new JsonObject { ["digest"] = "sha256:a", ["users"] = new JsonArray() },
                ["machine_password"] = new JsonObject { ["max_age_days"] = 5000, ["rotate_now"] = true },
                ["laps"] = new JsonObject { ["enabled"] = true, ["max_seq"] = 17 },
                ["actions"] = new JsonArray("resync"),
            },
        };
        var r = CheckinResponse.Parse(o);
        Assert.True(r.Realm.Unchanged);
        Assert.Equal("sha256:r", r.Realm.Digest);
        Assert.True(r.Accounts.HasValue);
        Assert.False(r.Policy.HasValue);
        Assert.Equal(365, r.MachinePassword.MaxAgeDays);
        Assert.Equal(17, r.Laps.MaxSeq);
        Assert.Equal(["resync"], r.Actions);
    }
}

public class ServerSelectionTests
{
    [Fact]
    public void Preferred_first_then_deterministic_rotation()
    {
        var servers = new[] { "ipa1.corp.example", "ipa2.corp.example", "ipa3.corp.example" };
        var a = ServerSelection.Order("ipa2.corp.example", servers, "ws042.corp.example");
        Assert.Equal("ipa2.corp.example", a[0]);
        Assert.Equal(3, a.Count);
        Assert.Equal(a, ServerSelection.Order("ipa2.corp.example", servers, "ws042.corp.example"));
        var first = Enumerable.Range(0, 50).Select(i => ServerSelection.Order(null, servers, $"ws{i}.corp.example")[0]).Distinct().Count();
        Assert.True(first > 1, "load is spread over servers");
    }

    [Fact]
    public void Backoff_is_full_jitter_and_capped()
    {
        Assert.Equal(TimeSpan.Zero, ServerSelection.Backoff(3, 0, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(30)));
        Assert.Equal(TimeSpan.FromSeconds(8), ServerSelection.Backoff(3, 1, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(30)));
        Assert.Equal(TimeSpan.FromSeconds(30), ServerSelection.Backoff(10, 1, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(30)));
    }
}
