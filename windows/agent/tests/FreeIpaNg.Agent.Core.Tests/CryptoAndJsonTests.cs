using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Crypto;
using FreeIpaNg.Agent.Core.Tests.Fakes;

namespace FreeIpaNg.Agent.Core.Tests;

public class CanonicalJsonTests
{
    private static JsonObject LoadVectors(string name)
        => JsonAccess.ParseObject(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", name)));

    [Fact]
    public void Matches_python_json_dumps_vectors()
    {
        var doc = LoadVectors("canonical-json.json");
        var vectors = (JsonArray)doc["vectors"]!;
        Assert.NotEmpty(vectors);
        foreach (var v in vectors.OfType<JsonObject>())
        {
            Assert.Equal((string)v["canonical"]!, CanonicalJson.SerializeToString(v["input"]));
        }
    }

    [Fact]
    public void Digest_format_is_sha256_lowercase_hex()
    {
        var d = CanonicalJson.Digest(new JsonObject { ["a"] = 1 });
        Assert.Matches("^sha256:[0-9a-f]{64}$", d);
        Assert.Equal("sha256:" + Convert.ToHexStringLower(SHA256.HashData("{\"a\":1}"u8)), d);
    }

    [Fact]
    public void Rejects_floats_and_lone_surrogates()
    {
        Assert.Throws<NotSupportedException>(() => CanonicalJson.Serialize(JsonNode.Parse("{\"a\":1.5}")));
        Assert.Throws<ArgumentException>(() => CanonicalJson.Serialize(new JsonObject { ["a"] = "\ud800x" }));
    }

    [Fact]
    public void Code_point_ordering_differs_from_utf16_for_astral_keys()
    {
        var o = new JsonObject { ["￿"] = 1, ["\U0001F511"] = 2 };
        Assert.Equal("{\"￿\":1,\"\U0001F511\":2}", CanonicalJson.SerializeToString(o));
    }
}

public class JweTests
{
    private static JsonObject Vectors() => JsonAccess.ParseObject(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", "jwe-escrow-p384.json")));

    [Fact]
    public void Decrypts_jwcrypto_vectors_with_bound_header()
    {
        var cases = (JsonArray)Vectors()["cases"]!;
        Assert.True(cases.Count >= 2);
        foreach (var c in cases.OfType<JsonObject>())
        {
            using var key = TestJweDecryptor.ImportPrivate((JsonObject)c["private_jwk"]!);
            var (header, plaintext) = TestJweDecryptor.Decrypt((string)c["jwe"]!, key);
            Assert.True(JsonNode.DeepEquals(c["fng"], header["fng"]));
            Assert.Equal(CanonicalJson.SerializeToString(c["plaintext"]), plaintext);
            Assert.Equal((string)c["public_jwk"]!["kid"]!, (string)header["kid"]!);
            Assert.Equal(JweEncryptor.ContentType, (string)header["cty"]!);
        }
    }

    [Fact]
    public void Kid_is_the_rfc7638_thumbprint_of_the_vector_key()
    {
        var c = (JsonObject)((JsonArray)Vectors()["cases"]!)[0]!;
        var pub = (JsonObject)c["public_jwk"]!;
        Assert.Equal((string)pub["kid"]!, EcPublicJwk.Parse(pub).Thumbprint());
    }

    [Fact]
    public void Agent_envelope_round_trips_and_binds_the_fng_header()
    {
        using var key = new TestEscrowKey();
        var fng = EscrowHeaders.Laps("ws042.corp.example", "huid-1", new DateTimeOffset(2026, 10, 23, 10, 0, 0, TimeSpan.Zero), "fngadmin", 7);
        var plain = new JsonObject { ["acct"] = "fngadmin", ["password"] = "Xk7pQ2mZr9TbW4hNc3Vd8sLy" };
        var compact = JweEncryptor.Encrypt(EcPublicJwk.Parse(key.PublicJwk), key.Kid, fng, plain);
        var parts = compact.Split('.');
        Assert.Equal(5, parts.Length);
        Assert.Equal(string.Empty, parts[1]);
        Assert.Equal(12, Base64Url.Decode(parts[2]).Length);
        Assert.Equal(16, Base64Url.Decode(parts[4]).Length);
        Assert.DoesNotContain("Xk7pQ2mZr9TbW4hNc3Vd8sLy", compact, StringComparison.Ordinal);

        var (header, plaintext) = TestJweDecryptor.Decrypt(compact, key.Key);
        Assert.Equal("{\"acct\":\"fngadmin\",\"password\":\"Xk7pQ2mZr9TbW4hNc3Vd8sLy\"}", plaintext);
        Assert.Equal(7, (long)header["fng"]!["seq"]!);
        Assert.Equal("P-384", (string)header["epk"]!["crv"]!);
        Assert.Null(header["epk"]!["d"]);

        // Tampering with the protected header (AAD) breaks authentication.
        var tampered = Base64Url.Encode(Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(Base64Url.Decode(parts[0])).Replace("\"seq\":7", "\"seq\":8", StringComparison.Ordinal)))
            + "." + string.Join('.', parts.Skip(1));
        Assert.ThrowsAny<CryptographicException>(() => TestJweDecryptor.Decrypt(tampered, key.Key));
    }

    [Fact]
    public void Encrypt_refuses_kid_that_is_not_the_thumbprint()
    {
        using var key = new TestEscrowKey();
        var fng = EscrowHeaders.Laps("h", "u", DateTimeOffset.UtcNow, "a", 1);
        Assert.Throws<CryptographicException>(() => JweEncryptor.Encrypt(EcPublicJwk.Parse(key.PublicJwk), "other-kid", fng, new JsonObject()));
    }

    [Fact]
    public void Parse_rejects_private_and_wrong_curve_keys()
    {
        using var key = new TestEscrowKey();
        var priv = (JsonObject)key.PublicJwk.DeepClone();
        priv["d"] = "AAAA";
        Assert.Throws<CryptographicException>(() => EcPublicJwk.Parse(priv));
        var p256 = (JsonObject)key.PublicJwk.DeepClone();
        p256["crv"] = "P-256";
        Assert.Throws<CryptographicException>(() => EcPublicJwk.Parse(p256));
        var invalidPoint = (JsonObject)key.PublicJwk.DeepClone();
        invalidPoint["y"] = Base64Url.Encode(new byte[48]);
        Assert.ThrowsAny<CryptographicException>(() =>
        {
            using var e = EcPublicJwk.Parse(invalidPoint).ToEcdh();
        });
    }

    [Fact]
    public void Concat_kdf_matches_rfc7518_appendix_c()
    {
        // RFC 7518 Appendix C (ECDH-ES, A128GCM, apu "Alice", apv "Bob").
        var z = new byte[] { 158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49, 110, 163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196 };
        var key = ConcatKdf.DeriveKey(z, "A128GCM", 128, "Alice"u8, "Bob"u8);
        Assert.Equal("VqqN6vgjbSBcIijNcacQGg", Base64Url.Encode(key));
    }

    [Fact]
    public void Envelope_size_limit()
    {
        using var key = new TestEscrowKey();
        var fng = EscrowHeaders.Laps("h", "u", DateTimeOffset.UtcNow, "a", 1);
        Assert.Throws<CryptographicException>(() => JweEncryptor.Encrypt(EcPublicJwk.Parse(key.PublicJwk), key.Kid, fng,
            new JsonObject { ["password"] = new string('x', 9000) }));
    }
}

/// <summary>
/// Emits <c>tests/vectors/jwe-agent-p384.json</c> (agent → server direction) when <c>FNG_EMIT_AGENT_VECTOR</c>
/// names the output file; <c>generate_vectors.py --verify-agent</c> then decrypts it with jwcrypto.
/// Without the variable it verifies the committed file is decryptable by the test decryptor.
/// </summary>
public class AgentVectorEmitter
{
    [Fact]
    public void Emit_or_verify_agent_vector()
    {
        var target = Environment.GetEnvironmentVariable("FNG_EMIT_AGENT_VECTOR");
        var vectors = JsonAccess.ParseObject(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", "jwe-escrow-p384.json")));
        var first = (JsonObject)((JsonArray)vectors["cases"]!)[0]!;
        var priv = (JsonObject)first["private_jwk"]!;
        var pub = (JsonObject)first["public_jwk"]!;
        var kid = (string)pub["kid"]!;
        if (target is null)
        {
            var committed = Path.Combine(AppContext.BaseDirectory, "vectors", "jwe-agent-p384.json");
            if (!File.Exists(committed))
            {
                return;
            }

            var doc = JsonAccess.ParseObject(File.ReadAllBytes(committed));
            foreach (var c in ((JsonArray)doc["cases"]!).OfType<JsonObject>())
            {
                using var k = TestJweDecryptor.ImportPrivate((JsonObject)c["private_jwk"]!);
                var (header, plain) = TestJweDecryptor.Decrypt((string)c["jwe"]!, k);
                Assert.True(JsonNode.DeepEquals(c["fng"], header["fng"]));
                Assert.Equal(CanonicalJson.SerializeToString(c["plaintext"]), plain);
            }

            return;
        }

        var ts = new DateTimeOffset(2026, 10, 23, 10, 0, 0, TimeSpan.Zero);
        var cases = new JsonArray();
        var laps = (EscrowHeaders.Laps("ws042.corp.example", "8a3e2c10-1d6f-11f1-9c2b-525400a1b2c3", ts, "fngadmin", 21),
            new JsonObject { ["acct"] = "fngadmin", ["password"] = "Pq3mZr9TbW4hNc3Vd8sLyXk7" });
        var bl = (EscrowHeaders.BitLocker("ws042.corp.example", "8a3e2c10-1d6f-11f1-9c2b-525400a1b2c3", ts,
                "{5D1C8E9A-0B6F-4E27-9F31-2A4C6B8D0E1F}", "C:", "{0E2D4C6B-8A9F-4B1D-A3C5-E7F90B1D3F5A}"),
            new JsonObject { ["pid"] = "{0E2D4C6B-8A9F-4B1D-A3C5-E7F90B1D3F5A}", ["recovery_password"] = "111111-222222-333333-444444-555555-666666-777777-888888" });
        foreach (var (fng, plain) in new[] { laps, bl })
        {
            var jwe = JweEncryptor.Encrypt(EcPublicJwk.Parse(pub), kid, fng, plain);
            cases.Add(new JsonObject
            {
                ["private_jwk"] = priv.DeepClone(),
                ["public_jwk"] = pub.DeepClone(),
                ["fng"] = fng,
                ["plaintext"] = plain,
                ["jwe"] = jwe,
            });
        }

        var outDoc = new JsonObject { ["generator"] = "fng-agent JweEncryptor (.NET)", ["cases"] = cases };
        File.WriteAllText(target, outDoc.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
    }
}
