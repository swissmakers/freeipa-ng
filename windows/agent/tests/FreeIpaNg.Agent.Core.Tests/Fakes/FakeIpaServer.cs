using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Transport;

namespace FreeIpaNg.Agent.Core.Tests.Fakes;

/// <summary>
/// A programmable freeipa-ng server for the agent contract (design §7.3–§7.6): CA bootstrap, the session
/// enrollment endpoint, and JSON-RPC <c>winjoin</c>/<c>wincheckin</c>/<c>winhost_rotate_password</c>. Keys are
/// kept in sync with <see cref="FakeKerberosClient"/>.
/// </summary>
public sealed class FakeIpaServer
{
    public const string Realm = "CORP.EXAMPLE";
    public const string Domain = "corp.example";

    private readonly FakeKerberosClient _kdc;
    private readonly FakeClock _clock;

    public FakeIpaServer(FakeKerberosClient kdc, FakeClock clock, params string[] servers)
    {
        _kdc = kdc;
        _clock = clock;
        Servers = servers.Length > 0 ? [.. servers] : ["ipa1.corp.example", "ipa2.corp.example"];
        Ca = TestPki.CreateCa("Certificate Authority");
        CaPin = Fingerprint.Sha256Hex(Ca.RawData);
        foreach (var s in Servers)
        {
            _kdc.Passwords["HTTP/" + s + "@" + Realm] = "service";
        }
    }

    public List<string> Servers { get; }

    public System.Security.Cryptography.X509Certificates.X509Certificate2 Ca { get; }

    public string CaPin { get; }

    public string HostUniqueId { get; set; } = "8a3e2c10-1d6f-11f1-9c2b-525400a1b2c3";

    /// <summary>Valid OTPs by FQDN.</summary>
    public Dictionary<string, string> Otps { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Tokens (compact) with remaining uses and home server.</summary>
    public Dictionary<string, (int Uses, string Home)> Tokens { get; } = new(StringComparer.Ordinal);

    public HashSet<string> ExistingHosts { get; } = new(StringComparer.OrdinalIgnoreCase);

    public string AdminPassword { get; set; } = "admin-password";

    /// <summary>When set, the next winjoin succeeds on the server but the response is lost (HTTP 503).</summary>
    public bool LoseNextJoinResponse { get; set; }

    public bool LoseNextRotateResponse { get; set; }

    public bool RejectNextEnvelope { get; set; }

    public int JoinCalls { get; private set; }

    public int CheckinCalls { get; private set; }

    public int RotateCalls { get; private set; }

    public List<JsonObject> CheckinRequests { get; } = [];

    public DateTimeOffset? PasswordLastSet { get; private set; }

    public int Kvno { get; private set; }

    // Check-in content.
    public JsonObject Accounts { get; set; } = new() { ["truncated"] = false, ["grace_days"] = 30, ["users"] = new JsonArray() };

    public JsonObject LocalGroups { get; set; } = new() { ["groups"] = new JsonArray() };

    public JsonObject Policy { get; set; } = new() { ["machine"] = new JsonArray(), ["user_sets"] = new JsonObject(), ["user_map"] = new JsonObject() };

    public JsonObject LapsConfig { get; set; } = new() { ["enabled"] = false };

    public JsonObject BitLockerConfig { get; set; } = new() { ["escrow"] = false };

    public JsonObject? Agent { get; set; }

    public List<string> Actions { get; } = [];

    public long LapsMaxSeq { get; private set; }

    public List<string> LapsEnvelopes { get; } = [];

    public List<(string Pid, string Kid, string Envelope)> BitLockerEnvelopes { get; } = [];

    public long LapsAppliedSeqReported { get; private set; }

    public JsonObject RealmSection(string host)
        => new()
        {
            ["realm"] = Realm,
            ["domain"] = Domain,
            ["realm_domains"] = new JsonArray("corp.example"),
            ["servers"] = JsonAccess.ToJsonArray(Servers),
            ["kdcs"] = JsonAccess.ToJsonArray(Servers),
            ["kpasswd"] = JsonAccess.ToJsonArray(Servers.Take(3)),
            ["kdc_proxy"] = null,
            ["ntp"] = new JsonArray(),
            ["enctypes"] = new JsonArray("aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"),
            ["default_logon_domain"] = Realm,
            ["realm_flags"] = new JsonArray("tcpsupported"),
            ["ca_chain_pem"] = TestPki.Pem(Ca),
            ["checkin_interval"] = 900,
            ["netbios_name"] = host.Split('.')[0].ToUpperInvariant(),
            ["ipauniqueid"] = HostUniqueId,
        };

    public void Attach(FakeHttpTransport http)
    {
        ArgumentNullException.ThrowIfNull(http);
        http.Unvalidated = uri => uri.AbsolutePath == "/ipa/config/ca.crt"
            ? new HttpResponseData(200, new Dictionary<string, string> { ["Date"] = _clock.UtcNow.ToString("r", CultureInfo.InvariantCulture) }, Encoding.UTF8.GetBytes(TestPki.Pem(Ca)))
            : new HttpResponseData(404, new Dictionary<string, string>(), []);
        http.Handler = Handle;
    }

    private HttpResponseData Handle(HttpRequestData r)
    {
        var server = r.Uri.Host;
        if (!r.Headers.TryGetValue("Referer", out var referer) || referer != $"https://{server}/ipa")
        {
            return new HttpResponseData(403, new Dictionary<string, string>(), []);
        }

        return r.Uri.AbsolutePath switch
        {
            "/ipa/session/winjoin" => SessionJoin(server, Http.Body(r)),
            "/ipa/json" => JsonRpc(server, r),
            _ => new HttpResponseData(404, new Dictionary<string, string>(), []),
        };
    }

    private static HttpResponseData Error(string name, string message, JsonObject? data = null, int code = 4000)
        => Http.Json(new JsonObject
        {
            ["result"] = null,
            ["error"] = new JsonObject { ["code"] = code, ["name"] = name, ["message"] = message, ["data"] = data ?? new JsonObject() },
            ["id"] = null,
            ["principal"] = null,
            ["version"] = "5.0.0",
        });

    private static HttpResponseData Result(JsonObject result)
        => Http.Json(new JsonObject { ["result"] = new JsonObject { ["result"] = result }, ["error"] = null, ["id"] = 0, ["principal"] = null, ["version"] = "5.0.0" });

    private HttpResponseData SessionJoin(string server, JsonObject body)
    {
        JoinCalls++;
        var auth = (JsonObject)body["auth"]!;
        var p = (JsonObject)body["params"]!;
        var fqdn = (string)p["fqdn"]!;
        switch ((string?)auth["type"])
        {
            case "otp":
                if (!Otps.TryGetValue(fqdn, out var otp) || otp != (string?)auth["otp"])
                {
                    return Error("InvalidCredentials", "invalid credentials");
                }

                Otps.Remove(fqdn);
                break;
            case "token":
                var token = (string)auth["token"]!;
                if (!Tokens.TryGetValue(token, out var t))
                {
                    return Error("InvalidCredentials", "invalid credentials");
                }

                if (!string.Equals(t.Home, server, StringComparison.OrdinalIgnoreCase))
                {
                    return Error("TokenWrongServer", "wrong server", new JsonObject { ["server"] = t.Home });
                }

                if (t.Uses <= 0)
                {
                    return Error("TokenConsumed", "token consumed");
                }

                if (ExistingHosts.Contains(fqdn))
                {
                    return Error("HostExists", "host exists");
                }

                Tokens[token] = (t.Uses - 1, t.Home);
                break;
            default:
                return new HttpResponseData(400, new Dictionary<string, string>(), []);
        }

        return CompleteJoin(server, fqdn, p, (string)auth["type"]!);
    }

    private HttpResponseData CompleteJoin(string server, string fqdn, JsonObject p, string via)
    {
        var pw = (string?)p["machine_password"];
        var generated = pw is null;
        pw ??= new string('G', 120);
        _kdc.Passwords["host/" + fqdn + "@" + Realm] = pw;
        ExistingHosts.Add(fqdn);
        Kvno = 1;
        PasswordLastSet = _clock.UtcNow;
        if (LoseNextJoinResponse)
        {
            LoseNextJoinResponse = false;
            return new HttpResponseData(503, new Dictionary<string, string>(), []);
        }

        var result = RealmSection(fqdn);
        result["fqdn"] = fqdn;
        result["host_principal"] = $"host/{fqdn}@{Realm}";
        result["aliases"] = new JsonArray();
        result["kvno"] = Kvno;
        result["machine_password_last_set"] = Rfc3339.Format(_clock.UtcNow);
        result["api_version"] = "2.258";
        result["enrolled_via"] = via;
        if (generated)
        {
            result["machine_password"] = pw;
        }

        return Http.Json(new JsonObject { ["result"] = result, ["error"] = null, ["id"] = null, ["principal"] = null, ["version"] = "5.0.0" });
    }

    private HttpResponseData JsonRpc(string server, HttpRequestData r)
    {
        if (!r.Headers.TryGetValue("Authorization", out var authz) || !authz.StartsWith("Negotiate ", StringComparison.Ordinal))
        {
            return new HttpResponseData(401, new Dictionary<string, string> { ["WWW-Authenticate"] = "Negotiate" }, []);
        }

        var token = Encoding.UTF8.GetString(Convert.FromBase64String(authz["Negotiate ".Length..]));
        var parts = token.Split(':');
        if (parts.Length != 3 || parts[0] != "krb5" || parts[2] != "HTTP/" + server)
        {
            return new HttpResponseData(401, new Dictionary<string, string>(), []);
        }

        var principal = parts[1];
        var body = Http.Body(r);
        var method = (string)body["method"]!;
        var prms = (JsonArray)body["params"]!;
        var args = (JsonArray)prms[0]!;
        var options = (JsonObject)prms[1]!;
        if ((string?)options["version"] != "2.258")
        {
            return Error("VersionError", "bad version");
        }

        switch (method)
        {
            case "winjoin/1":
                JoinCalls++;
                if (!principal.StartsWith("admin@", StringComparison.Ordinal))
                {
                    return Error("ACIError", "insufficient access", code: 2100);
                }

                var fqdn = (string)args[0]!;
                if (ExistingHosts.Contains(fqdn) && options["rejoin"] is null)
                {
                    return Error("DuplicateEntry", "host already enrolled", code: 4002);
                }

                var resp = CompleteJoin(server, fqdn, options, "admin");
                var env = JsonAccess.ParseObject(resp.Body);
                return Result((JsonObject)env["result"]!.DeepClone());
            case "wincheckin/1":
                return Checkin(server, principal, options);
            case "winhost_rotate_password/1":
                return Rotate(principal, options);
            default:
                return Error("CommandError", "unknown command");
        }
    }

    private HttpResponseData Rotate(string principal, JsonObject options)
    {
        RotateCalls++;
        if (PasswordLastSet is { } last && _clock.UtcNow - last < TimeSpan.FromMinutes(10))
        {
            return Error("ValidationError", "too soon", new JsonObject { ["name"] = "machine_password" }, 3009);
        }

        var host = principal[..principal.IndexOf('@', StringComparison.Ordinal)];
        _kdc.Passwords[principal] = (string)options["machine_password"]!;
        Kvno++;
        PasswordLastSet = _clock.UtcNow;
        _ = host;
        if (LoseNextRotateResponse)
        {
            LoseNextRotateResponse = false;
            return new HttpResponseData(504, new Dictionary<string, string>(), []);
        }

        return Result(new JsonObject
        {
            ["kvno"] = Kvno,
            ["enctypes"] = new JsonArray("aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"),
            ["machine_password_last_set"] = Rfc3339.Format(_clock.UtcNow),
        });
    }

    private static JsonObject WithDigest(JsonObject section)
    {
        var copy = (JsonObject)section.DeepClone();
        copy.Remove("digest");
        var digest = CanonicalJson.Digest(copy);
        copy["digest"] = digest;
        return copy;
    }

    private static JsonNode Section(JsonObject full, JsonObject? have, string name)
    {
        var d = (string)full["digest"]!;
        if (have is not null && (string?)have[name] == d)
        {
            return new JsonObject { ["digest"] = d, ["unchanged"] = true };
        }

        return full.DeepClone();
    }

    private HttpResponseData Checkin(string server, string principal, JsonObject options)
    {
        CheckinCalls++;
        CheckinRequests.Add((JsonObject)options.DeepClone());
        var fqdn = principal["host/".Length..principal.IndexOf('@', StringComparison.Ordinal)];
        var have = options["have"] as JsonObject;

        if (options["laps_envelope"] is JsonValue lv)
        {
            if (RejectNextEnvelope)
            {
                RejectNextEnvelope = false;
                return Error("ValidationError", "envelope rejected", new JsonObject { ["name"] = "laps_envelope" }, 3009);
            }

            var envelope = lv.GetValue<string>();
            var header = Crypto.JweEncryptor.ReadProtectedHeader(envelope);
            var seq = (long)header["fng"]!["seq"]!;
            if (seq > LapsMaxSeq)
            {
                LapsMaxSeq = seq;
                LapsEnvelopes.Add(envelope);
            }
        }

        if (options["bitlocker_envelopes"] is JsonArray bl)
        {
            foreach (var e in bl)
            {
                var envelope = e!.GetValue<string>();
                var header = Crypto.JweEncryptor.ReadProtectedHeader(envelope);
                BitLockerEnvelopes.RemoveAll(x => x.Pid == (string)header["fng"]!["pid"]!);
                BitLockerEnvelopes.Add(((string)header["fng"]!["pid"]!, (string)header["kid"]!, envelope));
            }
        }

        if (options["report"] is JsonObject report && report["laps"] is JsonObject rl)
        {
            LapsAppliedSeqReported = (long)rl["applied_seq"]!;
        }

        if (options["report"]?["applied"]?["actions"] is JsonArray done)
        {
            foreach (var a in done)
            {
                Actions.Remove(a!.GetValue<string>());
            }
        }

        var realm = WithDigest(RealmSection(fqdn));
        var laps = (JsonObject)LapsConfig.DeepClone();
        laps["max_seq"] = LapsMaxSeq;
        laps["applied_seq"] = LapsAppliedSeqReported;
        var blc = (JsonObject)BitLockerConfig.DeepClone();
        blc["escrowed"] = new JsonArray(BitLockerEnvelopes.Select(b => (JsonNode?)new JsonObject
        {
            ["volume"] = "{V}",
            ["protector_id"] = b.Pid,
            ["kid"] = b.Kid,
            ["ts"] = Rfc3339.Format(_clock.UtcNow),
        }).ToArray());

        var result = new JsonObject
        {
            ["server_time"] = Rfc3339.Format(ServerTime ?? _clock.UtcNow),
            ["server"] = server,
            ["realm"] = Section(realm, have, "realm"),
            ["accounts"] = Section(WithDigest(Accounts), have, "accounts"),
            ["local_groups"] = Section(WithDigest(LocalGroups), have, "local_groups"),
            ["policy"] = Section(WithDigest(Policy), have, "policy"),
            ["machine_password"] = new JsonObject { ["max_age_days"] = 30, ["rotate_now"] = false },
            ["laps"] = laps,
            ["bitlocker"] = blc,
            ["agent"] = Agent?.DeepClone() ?? new JsonObject { ["min_version"] = "1.0.0", ["update"] = null, ["update_required"] = false },
            ["actions"] = JsonAccess.ToJsonArray(Actions),
        };
        return Result(result);
    }

    public DateTimeOffset? ServerTime { get; set; }
}
