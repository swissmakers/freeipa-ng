// @vitest-environment node
/**
 * Archive/retrieve orchestration against a simulated KRA that unwraps the
 * session key with the transport private key (PKCS#1 v1.5 like a default
 * KRA, or OAEP like a FIPS KRA) and stores the payload.
 */
import { describe, expect, it } from "vitest";
import {
  constants as nodeConstants,
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  privateDecrypt,
  randomBytes as nodeRandomBytes,
} from "node:crypto";
import fixtures from "./vaultCryptoFixtures.json";
import {
  archiveVaultSecret,
  changeVaultKey,
  retrieveVaultSecret,
  VaultTransferRpc,
} from "src/utils/vaultTransfer";
import {
  base64Decode,
  base64Encode,
  utf8Decode,
  utf8Encode,
  VaultCryptoInfo,
} from "src/utils/vaultCrypto";

const rpcError = (code: number, name: string, message: string) => ({
  status: "CUSTOM_ERROR",
  error: `${name}: ${message}`,
  data: { code, name, message, kind: "ipa-rpc" },
});

class FakeKra {
  stored: Buffer | null = null;
  calls: { method: string; padding?: string }[] = [];
  modded: Record<string, string>[] = [];
  transportKey = createPrivateKey(fixtures.transport.private_pkcs8_pem);
  constructor(
    public mode: "pkcs1v15" | "oaep",
    public supported = ["aes-128-cbc", "des-ede3-cbc"]
  ) {}

  private unwrapSessionKey(wrapped: string, method: string): Buffer {
    const data = Buffer.from(base64Decode(wrapped));
    try {
      const key =
        this.mode === "pkcs1v15"
          ? privateDecrypt(
              {
                key: this.transportKey,
                padding: nodeConstants.RSA_PKCS1_PADDING,
              },
              data
            )
          : privateDecrypt(
              {
                key: this.transportKey,
                padding: nodeConstants.RSA_PKCS1_OAEP_PADDING,
                oaepHash: "sha256",
              },
              data
            );
      if (key.length !== 16) throw new Error("bad key");
      this.calls.push({ method, padding: this.mode });
      return key;
    } catch {
      this.calls.push({ method, padding: "rejected" });
      throw rpcError(3001, "EncodingError", "Unable to decrypt passphrase");
    }
  }

  rpc(): VaultTransferRpc {
    return {
      getConfig: async () => ({
        transportCert: fixtures.transport.cert_der_b64,
        wrappingSupportedAlgorithms: this.supported,
      }),
      archive: async ({ sessionKey, vaultData, nonce, wrappingAlgo }) => {
        expect(wrappingAlgo).toBe("aes-128-cbc");
        const key = this.unwrapSessionKey(sessionKey, "archive");
        const decipher = createDecipheriv(
          "aes-128-cbc",
          key,
          Buffer.from(base64Decode(nonce))
        );
        this.stored = Buffer.concat([
          decipher.update(Buffer.from(base64Decode(vaultData))),
          decipher.final(),
        ]);
        return {};
      },
      retrieve: async ({ sessionKey }) => {
        if (!this.stored) {
          throw rpcError(4001, "NotFound", "No archived data.");
        }
        const key = this.unwrapSessionKey(sessionKey, "retrieve");
        const iv = nodeRandomBytes(16);
        const cipher = createCipheriv("aes-128-cbc", key, iv);
        const data = Buffer.concat([
          cipher.update(this.stored),
          cipher.final(),
        ]);
        return {
          vaultData: data.toString("base64"),
          nonce: iv.toString("base64"),
        };
      },
      mod: async (fields) => {
        this.modded.push(fields as Record<string, string>);
        return {};
      },
    };
  }
}

const standard: VaultCryptoInfo = { type: "standard" };
const symmetric: VaultCryptoInfo = {
  type: "symmetric",
  salt: base64Decode(fixtures.pbkdf2.salt),
};
const asymmetric: VaultCryptoInfo = {
  type: "asymmetric",
  publicKeyPem: fixtures.asymmetric.public_pem,
};

describe("vault transfer", () => {
  it("archives and retrieves a standard vault through a PKCS#1 v1.5 KRA", async () => {
    const kra = new FakeKra("pkcs1v15");
    await archiveVaultSecret(kra.rpc(), standard, utf8Encode("s3cr3t"));
    expect(JSON.parse(kra.stored!.toString())).toEqual({
      data: base64Encode(utf8Encode("s3cr3t")),
    });
    const data = await retrieveVaultSecret(kra.rpc(), standard);
    expect(utf8Decode(data)).toBe("s3cr3t");
    expect(kra.calls.map((c) => c.padding)).toEqual(["pkcs1v15", "pkcs1v15"]);
  });

  it("falls back to RSA-OAEP when the KRA answers EncodingError", async () => {
    const kra = new FakeKra("oaep");
    await archiveVaultSecret(kra.rpc(), standard, utf8Encode("x"));
    await retrieveVaultSecret(kra.rpc(), standard);
    expect(kra.calls).toEqual([
      { method: "archive", padding: "rejected" },
      { method: "archive", padding: "oaep" },
      { method: "retrieve", padding: "rejected" },
      { method: "retrieve", padding: "oaep" },
    ]);
  });

  it("refuses a server without AES wrapping before sending anything", async () => {
    const kra = new FakeKra("pkcs1v15", ["des-ede3-cbc"]);
    await expect(
      archiveVaultSecret(kra.rpc(), standard, utf8Encode("x"))
    ).rejects.toMatchObject({ code: "unsupportedWrapping" });
    expect(kra.calls).toEqual([]);
  });

  it("stores symmetric secrets that the CLI can read and checks the password", async () => {
    const kra = new FakeKra("pkcs1v15");
    const rpc = kra.rpc();
    // empty vault: no password check possible, archive with the password
    await archiveVaultSecret(rpc, symmetric, utf8Encode("first"), {
      password: "pw1",
    });
    // wrong password: refused before anything is stored
    await expect(
      archiveVaultSecret(rpc, symmetric, utf8Encode("second"), {
        password: "other",
      })
    ).rejects.toMatchObject({ code: "invalidCredentials" });
    expect(
      utf8Decode(await retrieveVaultSecret(rpc, symmetric, { password: "pw1" }))
    ).toBe("first");
    // payload is the CLI format: {"data": b64(fernet token)}
    const payload = JSON.parse(kra.stored!.toString());
    expect(Object.keys(payload)).toEqual(["data"]);
    expect(utf8Decode(base64Decode(payload.data)).startsWith("gAAAAA")).toBe(
      true
    );
  });

  it("reads a secret archived by the CLI", async () => {
    const kra = new FakeKra("pkcs1v15");
    kra.stored = Buffer.from(fixtures.symmetric_payload);
    const data = await retrieveVaultSecret(kra.rpc(), symmetric, {
      password: fixtures.pbkdf2.password,
    });
    expect(utf8Decode(data)).toBe(fixtures.symmetric_plaintext);
  });

  it("archives asymmetric secrets with the public key only", async () => {
    const kra = new FakeKra("pkcs1v15");
    await archiveVaultSecret(kra.rpc(), asymmetric, utf8Encode("pub"));
    await expect(
      retrieveVaultSecret(kra.rpc(), asymmetric, {
        privateKeyPem: fixtures.transport.private_pkcs8_pem,
      })
    ).rejects.toMatchObject({ code: "invalidCredentials" });
    const data = await retrieveVaultSecret(kra.rpc(), asymmetric, {
      privateKeyPem: fixtures.asymmetric.private_pkcs1_pem,
    });
    expect(utf8Decode(data)).toBe("pub");
  });

  it("changes the password of a symmetric vault and keeps the secret", async () => {
    const kra = new FakeKra("pkcs1v15");
    const rpc = kra.rpc();
    await archiveVaultSecret(rpc, symmetric, utf8Encode("keep me"), {
      password: "old",
    });
    await changeVaultKey(rpc, symmetric, {
      type: "symmetric",
      oldPassword: "old",
      newPassword: "new",
    });
    expect(kra.modded).toHaveLength(1);
    const newSalt = base64Decode(kra.modded[0].ipavaultsalt);
    expect(newSalt.length).toBe(16);
    expect(newSalt).not.toEqual(symmetric.salt);
    const data = await retrieveVaultSecret(
      rpc,
      { type: "symmetric", salt: newSalt },
      { password: "new" }
    );
    expect(utf8Decode(data)).toBe("keep me");
  });

  it("does not change anything when the old password is wrong", async () => {
    const kra = new FakeKra("pkcs1v15");
    const rpc = kra.rpc();
    await archiveVaultSecret(rpc, symmetric, utf8Encode("x"), {
      password: "old",
    });
    await expect(
      changeVaultKey(rpc, symmetric, {
        type: "symmetric",
        oldPassword: "nope",
        newPassword: "new",
      })
    ).rejects.toMatchObject({ code: "invalidCredentials" });
    expect(kra.modded).toEqual([]);
  });

  it("restores the old salt when the new secret cannot be stored", async () => {
    const kra = new FakeKra("pkcs1v15");
    const rpc = kra.rpc();
    await archiveVaultSecret(rpc, symmetric, utf8Encode("x"), {
      password: "old",
    });
    const failing: VaultTransferRpc = {
      ...rpc,
      archive: async () => {
        throw rpcError(903, "InternalError", "KRA down");
      },
    };
    await expect(
      changeVaultKey(failing, symmetric, {
        type: "symmetric",
        oldPassword: "old",
        newPassword: "new",
      })
    ).rejects.toMatchObject({ data: { code: 903 } });
    expect(kra.modded).toHaveLength(2);
    expect(kra.modded[1]).toEqual({ ipavaultsalt: fixtures.pbkdf2.salt });
  });

  it("rotates the key pair of an asymmetric vault", async () => {
    const kra = new FakeKra("pkcs1v15");
    const rpc = kra.rpc();
    kra.stored = Buffer.from(fixtures.asymmetric.payload);
    // the transport test key pair serves as the "new" vault key pair
    const { createPublicKey } = await import("node:crypto");
    const newPublicKeyPem = createPublicKey(kra.transportKey)
      .export({ type: "spki", format: "pem" })
      .toString();
    await changeVaultKey(rpc, asymmetric, {
      type: "asymmetric",
      oldPrivateKeyPem: fixtures.asymmetric.private_pkcs8_pem,
      newPublicKeyPem,
    });
    expect(kra.modded).toEqual([{ ipavaultpublickey: newPublicKeyPem }]);
    const data = await retrieveVaultSecret(
      rpc,
      { type: "asymmetric", publicKeyPem: newPublicKeyPem },
      { privateKeyPem: fixtures.transport.private_pkcs8_pem }
    );
    expect(base64Encode(data)).toBe(fixtures.asymmetric.plaintext_b64);
  });

  it("resets a symmetric vault whose password is unknown", async () => {
    const kra = new FakeKra("pkcs1v15");
    const rpc = kra.rpc();
    await archiveVaultSecret(rpc, symmetric, utf8Encode("lost"), {
      password: "forgotten",
    });
    await changeVaultKey(rpc, symmetric, {
      type: "symmetric",
      newPassword: "fresh",
      discard: true,
    });
    const salt = base64Decode(kra.modded[0].ipavaultsalt);
    const data = await retrieveVaultSecret(
      rpc,
      { type: "symmetric", salt },
      { password: "fresh" }
    );
    expect(data.length).toBe(0);
  });
});
