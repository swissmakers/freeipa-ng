// @vitest-environment node
/**
 * Vault cryptography against test vectors produced with python-cryptography
 * using the same calls as ipaclient/plugins/vault.py
 * (vaultCryptoFixtures.json, test keys only).
 */
import { describe, expect, it } from "vitest";
import {
  constants as nodeConstants,
  createPrivateKey,
  privateDecrypt,
} from "node:crypto";
import fixtures from "./vaultCryptoFixtures.json";
import {
  aesCbcDecrypt,
  base64Decode,
  base64Encode,
  bytesAsText,
  createTransportSession,
  decryptVaultPayload,
  deriveVaultKey,
  encryptVaultPayload,
  extractSpkiFromCertificate,
  fernetDecrypt,
  fernetEncrypt,
  loadTransportKey,
  MAX_VAULT_DATA_SIZE,
  privateKeyPemToPkcs8,
  publicKeyPemToSpki,
  rsaPkcs1v15Encrypt,
  unwrapFromTransport,
  utf8Decode,
  utf8Encode,
  VaultCryptoError,
  wrapForTransport,
} from "src/utils/vaultCrypto";

const salt = base64Decode(fixtures.pbkdf2.salt);
const transportCert = base64Decode(fixtures.transport.cert_der_b64);

const expectCode = async (promise: Promise<unknown>, code: string) => {
  await expect(promise).rejects.toBeInstanceOf(VaultCryptoError);
  await expect(promise).rejects.toMatchObject({ code });
};

describe("vault crypto: encodings and keys", () => {
  it("decodes standard and URL-safe base64", () => {
    const bytes = Uint8Array.from([251, 255, 191, 0, 1]);
    expect(base64Encode(bytes)).toBe("+/+/AAE=");
    expect(base64Decode("+/+/AAE=")).toEqual(bytes);
    expect(base64Decode("-_-_AAE")).toEqual(bytes);
    expect(() => base64Decode("a")).toThrow(VaultCryptoError);
    expect(() => base64Decode("ab$c")).toThrow(VaultCryptoError);
  });

  it("detects text and binary data", () => {
    expect(bytesAsText(utf8Encode("hello\nworld ✓"))).toBe("hello\nworld ✓");
    expect(bytesAsText(Uint8Array.from([0, 1, 2]))).toBeNull();
    expect(bytesAsText(Uint8Array.from([0xff, 0xfe]))).toBeNull();
  });

  it("derives the symmetric vault key like generate_symmetric_key", async () => {
    const key = await deriveVaultKey(fixtures.pbkdf2.password, salt);
    expect(base64Encode(key)).toBe(fixtures.pbkdf2.key);
  });

  it("extracts the SubjectPublicKeyInfo of a certificate", () => {
    expect(base64Encode(extractSpkiFromCertificate(transportCert))).toBe(
      fixtures.transport.spki_der_b64
    );
    expect(() =>
      extractSpkiFromCertificate(Uint8Array.from([0x30, 0x03, 0x02, 0x01]))
    ).toThrow(VaultCryptoError);
  });

  it("accepts SPKI and PKCS#1 public keys and refuses private keys", () => {
    const spki = publicKeyPemToSpki(fixtures.asymmetric.public_pem);
    expect(publicKeyPemToSpki(fixtures.asymmetric.public_pkcs1_pem)).toEqual(
      spki
    );
    expect(() =>
      publicKeyPemToSpki(fixtures.asymmetric.private_pkcs8_pem)
    ).toThrow(expect.objectContaining({ code: "privateKeyGiven" }));
    expect(() => publicKeyPemToSpki("not a key")).toThrow(
      expect.objectContaining({ code: "invalidPublicKey" })
    );
  });

  it("converts PKCS#1 private keys and refuses encrypted ones", () => {
    const pkcs8 = privateKeyPemToPkcs8(fixtures.asymmetric.private_pkcs8_pem);
    expect(privateKeyPemToPkcs8(fixtures.asymmetric.private_pkcs1_pem)).toEqual(
      pkcs8
    );
    expect(() =>
      privateKeyPemToPkcs8(fixtures.asymmetric.private_encrypted_pem)
    ).toThrow(expect.objectContaining({ code: "encryptedPrivateKey" }));
  });
});

describe("vault crypto: Fernet", () => {
  it("decrypts a token made by python-cryptography", async () => {
    const key = base64Decode(fixtures.pbkdf2.key);
    const payload = JSON.parse(fixtures.symmetric_payload);
    const plain = await fernetDecrypt(key, base64Decode(payload.data));
    expect(utf8Decode(plain)).toBe(fixtures.symmetric_plaintext);
  });

  it("round-trips and has the Fernet layout", async () => {
    const key = base64Decode(fixtures.pbkdf2.key);
    const token = await fernetEncrypt(key, utf8Encode("abc"), {
      timestamp: 1700000000,
      iv: new Uint8Array(16),
    });
    const raw = base64Decode(utf8Decode(token));
    expect(raw[0]).toBe(0x80);
    expect(new DataView(raw.buffer).getUint32(5)).toBe(1700000000);
    // version + ts + iv + 1 block + hmac
    expect(raw.length).toBe(1 + 8 + 16 + 16 + 32);
    expect(utf8Decode(await fernetDecrypt(key, token))).toBe("abc");
  });

  it("rejects a wrong key or a modified token as invalid credentials", async () => {
    const key = base64Decode(fixtures.pbkdf2.key);
    const token = await fernetEncrypt(key, utf8Encode("abc"));
    const otherKey = new Uint8Array(32);
    await expectCode(fernetDecrypt(otherKey, token), "invalidCredentials");
    const tampered = Uint8Array.from(token);
    tampered[30] = tampered[30] === 65 ? 66 : 65;
    await expectCode(fernetDecrypt(key, tampered), "invalidCredentials");
  });
});

describe("vault crypto: payloads (CLI format)", () => {
  it("opens a symmetric payload made by the CLI and checks the password", async () => {
    const vault = { type: "symmetric" as const, salt };
    const json = utf8Encode(fixtures.symmetric_payload);
    const plain = await decryptVaultPayload(vault, json, {
      password: fixtures.pbkdf2.password,
    });
    expect(utf8Decode(plain)).toBe(fixtures.symmetric_plaintext);
    await expectCode(
      decryptVaultPayload(vault, json, { password: "wrong" }),
      "invalidCredentials"
    );
  });

  it("opens an asymmetric payload made by the CLI (PKCS#8 and PKCS#1 keys)", async () => {
    const vault = {
      type: "asymmetric" as const,
      publicKeyPem: fixtures.asymmetric.public_pem,
    };
    const json = utf8Encode(fixtures.asymmetric.payload);
    for (const privateKeyPem of [
      fixtures.asymmetric.private_pkcs8_pem,
      fixtures.asymmetric.private_pkcs1_pem,
    ]) {
      const plain = await decryptVaultPayload(vault, json, { privateKeyPem });
      expect(base64Encode(plain)).toBe(fixtures.asymmetric.plaintext_b64);
    }
  });

  it("round-trips all vault types", async () => {
    const data = Uint8Array.from([0, 1, 2, 250, 255]);
    const standard = await encryptVaultPayload({ type: "standard" }, data);
    expect(JSON.parse(utf8Decode(standard))).toEqual({
      data: base64Encode(data),
    });
    expect(await decryptVaultPayload({ type: "standard" }, standard)).toEqual(
      data
    );

    const sym = { type: "symmetric" as const, salt };
    const symJson = await encryptVaultPayload(sym, data, { password: "pw" });
    expect(await decryptVaultPayload(sym, symJson, { password: "pw" })).toEqual(
      data
    );

    const asym = {
      type: "asymmetric" as const,
      publicKeyPem: fixtures.asymmetric.public_pem,
    };
    const asymJson = await encryptVaultPayload(asym, data);
    expect(Object.keys(JSON.parse(utf8Decode(asymJson))).sort()).toEqual([
      "data",
      "encrypted_key",
    ]);
    expect(
      await decryptVaultPayload(asym, asymJson, {
        privateKeyPem: fixtures.asymmetric.private_pkcs8_pem,
      })
    ).toEqual(data);
  });

  it("enforces the 1 MiB limit and the vault attributes", async () => {
    await expectCode(
      encryptVaultPayload(
        { type: "standard" },
        new Uint8Array(MAX_VAULT_DATA_SIZE + 1)
      ),
      "dataTooLarge"
    );
    await expectCode(
      encryptVaultPayload({ type: "symmetric" }, new Uint8Array(1), {
        password: "x",
      }),
      "missingSalt"
    );
    await expectCode(
      encryptVaultPayload({ type: "asymmetric" }, new Uint8Array(1)),
      "missingPublicKey"
    );
  });
});

describe("vault crypto: KRA transport", () => {
  const transportPrivateKey = createPrivateKey(
    fixtures.transport.private_pkcs8_pem
  );

  it("refuses servers without AES transport wrapping", async () => {
    await expectCode(
      loadTransportKey(transportCert, ["des-ede3-cbc"]),
      "unsupportedWrapping"
    );
    await expectCode(
      loadTransportKey(transportCert, undefined),
      "unsupportedWrapping"
    );
  });

  it("wraps the session key with RSAES-PKCS1-v1_5 (default KRA)", async () => {
    const transport = await loadTransportKey(transportCert, [
      "aes-128-cbc",
      "des-ede3-cbc",
    ]);
    expect(transport.wrappingAlgo).toBe("aes-128-cbc");
    expect(transport.k).toBe(256);
    const session = await createTransportSession(transport, "pkcs1v15");
    expect(session.sessionKey.length).toBe(16);
    expect(session.wrappedSessionKey.length).toBe(256);
    const unwrapped = privateDecrypt(
      {
        key: transportPrivateKey,
        padding: nodeConstants.RSA_PKCS1_PADDING,
      },
      session.wrappedSessionKey
    );
    expect(new Uint8Array(unwrapped)).toEqual(session.sessionKey);
    // fresh random padding every time
    expect(rsaPkcs1v15Encrypt(transport, session.sessionKey)).not.toEqual(
      rsaPkcs1v15Encrypt(transport, session.sessionKey)
    );
  });

  it("wraps the session key with RSA-OAEP-SHA256 (FIPS KRA)", async () => {
    const transport = await loadTransportKey(transportCert, ["aes-128-cbc"]);
    const session = await createTransportSession(transport, "oaep");
    const unwrapped = privateDecrypt(
      {
        key: transportPrivateKey,
        padding: nodeConstants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
      },
      session.wrappedSessionKey
    );
    expect(new Uint8Array(unwrapped)).toEqual(session.sessionKey);
  });

  it("encrypts the payload with AES-128-CBC under the session key", async () => {
    const transport = await loadTransportKey(transportCert, ["aes-128-cbc"]);
    const session = await createTransportSession(transport, "pkcs1v15");
    const payload = utf8Encode('{"data": ""}');
    const { vaultData, nonce } = await wrapForTransport(session, payload);
    expect(nonce.length).toBe(16);
    expect(vaultData.length).toBe(16);
    expect(await aesCbcDecrypt(session.sessionKey, nonce, vaultData)).toEqual(
      payload
    );
    expect(await unwrapFromTransport(session, nonce, vaultData)).toEqual(
      payload
    );
  });
});
