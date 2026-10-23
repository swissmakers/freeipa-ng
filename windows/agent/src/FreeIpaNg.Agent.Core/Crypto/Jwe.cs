using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Common;

namespace FreeIpaNg.Agent.Core.Crypto;

/// <summary>An EC P-384 public JWK (RFC 7517/7518) of the realm escrow key.</summary>
public sealed class EcPublicJwk
{
    public const string CurveP384 = "P-384";
    private const int CoordinateLength = 48;

    private EcPublicJwk(byte[] x, byte[] y, string? kid)
    {
        X = x;
        Y = y;
        Kid = kid;
    }

    public byte[] X { get; }

    public byte[] Y { get; }

    public string? Kid { get; }

    public static EcPublicJwk Parse(JsonObject jwk)
    {
        ArgumentNullException.ThrowIfNull(jwk);
        if (!string.Equals(JsonAccess.OptString(jwk, "kty"), "EC", StringComparison.Ordinal)
            || !string.Equals(JsonAccess.OptString(jwk, "crv"), CurveP384, StringComparison.Ordinal))
        {
            throw new CryptographicException("Escrow key must be an EC P-384 JWK.");
        }

        if (jwk.ContainsKey("d"))
        {
            throw new CryptographicException("Escrow key must be a public JWK.");
        }

        var x = Base64Url.Decode(JsonAccess.RequireString(jwk, "x"));
        var y = Base64Url.Decode(JsonAccess.RequireString(jwk, "y"));
        if (x.Length != CoordinateLength || y.Length != CoordinateLength)
        {
            throw new CryptographicException("Invalid P-384 coordinate length.");
        }

        return new EcPublicJwk(x, y, JsonAccess.OptString(jwk, "kid"));
    }

    /// <summary>RFC 7638 JWK thumbprint (SHA-256, base64url) — the server's <c>kid</c> (design §5.3).</summary>
    public string Thumbprint()
    {
        var json = "{\"crv\":\"" + CurveP384 + "\",\"kty\":\"EC\",\"x\":\"" + Base64Url.Encode(X) + "\",\"y\":\"" + Base64Url.Encode(Y) + "\"}";
        return Base64Url.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(json)));
    }

    public ECDiffieHellman ToEcdh()
    {
        var ecdh = ECDiffieHellman.Create();
        try
        {
            ecdh.ImportParameters(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP384,
                Q = new ECPoint { X = X, Y = Y },
            });
            return ecdh;
        }
        catch
        {
            ecdh.Dispose();
            throw;
        }
    }

    public static JsonObject ToJson(ECParameters p)
        => new()
        {
            ["kty"] = "EC",
            ["crv"] = CurveP384,
            ["x"] = Base64Url.Encode(p.Q.X),
            ["y"] = Base64Url.Encode(p.Q.Y),
        };
}

/// <summary>Concat KDF (NIST SP 800-56A §5.8.1, single-step, SHA-256) as profiled by RFC 7518 §4.6.2.</summary>
public static class ConcatKdf
{
    public static byte[] DeriveKey(ReadOnlySpan<byte> z, string algorithmId, int keyBits, ReadOnlySpan<byte> apu, ReadOnlySpan<byte> apv)
    {
        ArgumentNullException.ThrowIfNull(algorithmId);
        if (keyBits <= 0 || keyBits % 8 != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(keyBits));
        }

        var alg = Encoding.ASCII.GetBytes(algorithmId);
        var otherInfo = new byte[4 + alg.Length + 4 + apu.Length + 4 + apv.Length + 4];
        var o = otherInfo.AsSpan();
        BinaryPrimitives.WriteInt32BigEndian(o, alg.Length);
        alg.CopyTo(o[4..]);
        var pos = 4 + alg.Length;
        BinaryPrimitives.WriteInt32BigEndian(o[pos..], apu.Length);
        apu.CopyTo(o[(pos + 4)..]);
        pos += 4 + apu.Length;
        BinaryPrimitives.WriteInt32BigEndian(o[pos..], apv.Length);
        apv.CopyTo(o[(pos + 4)..]);
        pos += 4 + apv.Length;
        BinaryPrimitives.WriteInt32BigEndian(o[pos..], keyBits);

        var keyLen = keyBits / 8;
        var output = new byte[keyLen];
        var round = new byte[4 + z.Length + otherInfo.Length];
        try
        {
            var produced = 0;
            for (var counter = 1; produced < keyLen; counter++)
            {
                var r = round.AsSpan();
                BinaryPrimitives.WriteInt32BigEndian(r, counter);
                z.CopyTo(r[4..]);
                otherInfo.CopyTo(r[(4 + z.Length)..]);
                var hash = SHA256.HashData(round);
                var take = Math.Min(hash.Length, keyLen - produced);
                hash.AsSpan(0, take).CopyTo(output.AsSpan(produced));
                CryptographicOperations.ZeroMemory(hash);
                produced += take;
            }

            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(round);
        }
    }
}

/// <summary>
/// Escrow envelopes (design §10.2): JWE compact serialization, <c>alg=ECDH-ES</c> (direct key agreement),
/// <c>enc=A256GCM</c>, curve P-384, Concat KDF with <c>AlgorithmID="A256GCM"</c>, empty <c>apu</c>/<c>apv</c>.
/// The AAD is the ASCII of the base64url protected header, so the <c>fng</c> context is authenticated.
/// </summary>
public static class JweEncryptor
{
    public const int MaxEnvelopeBytes = 8 * 1024;
    public const string ContentType = "application/vnd.freeipa-ng.escrow+json";
    private const string Enc = "A256GCM";

    /// <summary>Encrypts <paramref name="plaintext"/> (canonical JSON) to <paramref name="recipient"/>.</summary>
    /// <param name="recipient">The escrow public key.</param>
    /// <param name="kid">The escrow <c>kid</c>; it must equal the RFC 7638 thumbprint of <paramref name="recipient"/>.</param>
    /// <param name="fng">The <c>fng</c> header object (host binding).</param>
    /// <param name="plaintext">The secret document; the caller zeroes nothing here, the UTF-8 copy is zeroed.</param>
    public static string Encrypt(EcPublicJwk recipient, string kid, JsonObject fng, JsonObject plaintext)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        ArgumentException.ThrowIfNullOrEmpty(kid);
        ArgumentNullException.ThrowIfNull(fng);
        ArgumentNullException.ThrowIfNull(plaintext);
        if (!string.Equals(recipient.Thumbprint(), kid, StringComparison.Ordinal))
        {
            throw new CryptographicException("Escrow kid does not match the key thumbprint.");
        }

        if (recipient.Kid is not null && !string.Equals(recipient.Kid, kid, StringComparison.Ordinal))
        {
            throw new CryptographicException("Escrow JWK kid differs from the selected kid.");
        }

        using var peer = recipient.ToEcdh();
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        var epk = EcPublicJwk.ToJson(ephemeral.ExportParameters(includePrivateParameters: false));

        var header = new JsonObject
        {
            ["alg"] = "ECDH-ES",
            ["enc"] = Enc,
            ["kid"] = kid,
            ["epk"] = epk,
            ["cty"] = ContentType,
            ["fng"] = fng.DeepClone(),
        };
        var headerB64 = Base64Url.Encode(CanonicalJson.Serialize(header));
        var aad = Encoding.ASCII.GetBytes(headerB64);

        var z = ephemeral.DeriveRawSecretAgreement(peer.PublicKey);
        var cek = ConcatKdf.DeriveKey(z, Enc, 256, [], []);
        var plain = CanonicalJson.Serialize(plaintext);
        var iv = RandomNumberGenerator.GetBytes(12);
        var cipher = new byte[plain.Length];
        var tag = new byte[16];
        try
        {
            using var gcm = new AesGcm(cek, tagSizeInBytes: 16);
            gcm.Encrypt(iv, plain, cipher, tag, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(z);
            CryptographicOperations.ZeroMemory(cek);
            CryptographicOperations.ZeroMemory(plain);
        }

        var compact = string.Concat(headerB64, "..", Base64Url.Encode(iv), ".", Base64Url.Encode(cipher), ".", Base64Url.Encode(tag));
        if (compact.Length > MaxEnvelopeBytes)
        {
            throw new CryptographicException("Escrow envelope exceeds 8 KiB.");
        }

        return compact;
    }

    /// <summary>Decodes the protected header of an envelope (no decryption).</summary>
    public static JsonObject ReadProtectedHeader(string compact)
    {
        ArgumentNullException.ThrowIfNull(compact);
        var parts = compact.Split('.');
        if (parts.Length != 5)
        {
            throw new FormatException("Not a JWE compact serialization.");
        }

        return JsonAccess.ParseObject(Base64Url.Decode(parts[0]));
    }
}

/// <summary>Builds the <c>fng</c> header objects of §10.2.</summary>
public static class EscrowHeaders
{
    public static JsonObject Laps(string host, string hostUniqueId, DateTimeOffset ts, string account, long seq)
        => new()
        {
            ["v"] = 1,
            ["typ"] = "laps",
            ["host"] = host,
            ["huid"] = hostUniqueId,
            ["ts"] = Rfc3339.Format(ts),
            ["acct"] = account,
            ["seq"] = seq,
        };

    public static JsonObject BitLocker(string host, string hostUniqueId, DateTimeOffset ts, string volume, string drive, string protectorId)
        => new()
        {
            ["v"] = 1,
            ["typ"] = "bitlocker",
            ["host"] = host,
            ["huid"] = hostUniqueId,
            ["ts"] = Rfc3339.Format(ts),
            ["vol"] = volume,
            ["drive"] = drive,
            ["pid"] = protectorId,
        };
}
