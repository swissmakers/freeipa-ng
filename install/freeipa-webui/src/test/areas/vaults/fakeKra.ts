/**
 * Simulated KRA for page tests: JSON-RPC handlers (mockIpaServer) of
 * vaultconfig_show, vault_archive_internal and vault_retrieve_internal that
 * unwrap the session key with the transport test key (PKCS#1 v1.5 like a
 * default KRA, or OAEP like a FIPS KRA) and store one payload per vault.
 */
import {
  constants as nodeConstants,
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  privateDecrypt,
  randomBytes,
} from "node:crypto";
import { rpcError, RpcHandler } from "src/test/rpcMock";
import fixtures from "./vaultCryptoFixtures.json";

type Bytes = { __base64__: string };
const bytes = (value: unknown) =>
  Buffer.from((value as Bytes).__base64__, "base64");

const containerKey = (cn: string, options: Record<string, unknown>) =>
  options.shared
    ? `shared/${cn}`
    : options.service
      ? `service:${options.service}/${cn}`
      : options.username
        ? `user:${options.username}/${cn}`
        : `own/${cn}`;

export interface FakeKra {
  handlers: Record<string, RpcHandler>;
  /** Stored payloads (JSON text) by container key ("user:admin/v1"). */
  stored: Map<string, string>;
  /** Padding used by every successful unwrap ("rejected" on failure). */
  paddings: string[];
}

export const createFakeKra = (mode: "pkcs1v15" | "oaep" = "pkcs1v15") => {
  const transportKey = createPrivateKey(fixtures.transport.private_pkcs8_pem);
  const stored = new Map<string, string>();
  const paddings: string[] = [];

  const unwrap = (wrapped: unknown) => {
    try {
      const key = privateDecrypt(
        mode === "pkcs1v15"
          ? { key: transportKey, padding: nodeConstants.RSA_PKCS1_PADDING }
          : {
              key: transportKey,
              padding: nodeConstants.RSA_PKCS1_OAEP_PADDING,
              oaepHash: "sha256",
            },
        bytes(wrapped)
      );
      if (key.length !== 16) throw new Error("bad key");
      paddings.push(mode);
      return key;
    } catch {
      paddings.push("rejected");
      return null;
    }
  };

  const handlers: Record<string, RpcHandler> = {
    vaultconfig_show: () => ({
      result: {
        transport_cert: { __base64__: fixtures.transport.cert_der_b64 },
        kra_server_server: ["webui1.ipa.test"],
        wrapping_default_algorithm: "aes-128-cbc",
        wrapping_supported_algorithms: ["aes-128-cbc", "des-ede3-cbc"],
      },
      summary: null,
      value: null,
    }),
    vault_archive_internal: ([cn], options) => {
      const key = unwrap(options.session_key);
      if (!key) {
        return rpcError(3001, "EncodingError", "Unable to archive key");
      }
      const decipher = createDecipheriv(
        "aes-128-cbc",
        key,
        bytes(options.nonce)
      );
      const payload = Buffer.concat([
        decipher.update(bytes(options.vault_data)),
        decipher.final(),
      ]);
      stored.set(containerKey(String(cn), options), payload.toString());
      return { result: {}, value: cn, summary: `Archived data into "${cn}"` };
    },
    vault_retrieve_internal: ([cn], options) => {
      const payload = stored.get(containerKey(String(cn), options));
      if (payload === undefined) {
        return rpcError(4001, "NotFound", "No archived data.");
      }
      const key = unwrap(options.session_key);
      if (!key) {
        return rpcError(3001, "EncodingError", "Unable to retrieve key");
      }
      const iv = randomBytes(16);
      const cipher = createCipheriv("aes-128-cbc", key, iv);
      const data = Buffer.concat([
        cipher.update(Buffer.from(payload)),
        cipher.final(),
      ]);
      return {
        result: {
          vault_data: { __base64__: data.toString("base64") },
          nonce: { __base64__: iv.toString("base64") },
        },
        value: cn,
        summary: `Retrieved data from vault "${cn}"`,
      };
    },
  };

  return { handlers, stored, paddings } as FakeKra;
};
