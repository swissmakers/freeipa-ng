/**
 * Archive/retrieve vault secrets from the browser, following
 * ipaclient/plugins/vault.py (vault_archive, vault_retrieve, vault_mod,
 * vault_add). The RPC calls are injected (VaultTransferRpc) so this runs
 * with the RTK Query endpoints in the UI and with stubs in tests.
 *
 * Transport: the session key is wrapped with RSAES-PKCS1-v1_5 first and
 * with RSA-OAEP when the server answers EncodingError (KRA configured for
 * OAEP), exactly like ModVaultData.internal() of the CLI. The transport
 * certificate is fetched fresh for every operation (no cache to go stale).
 */
import { getRpcError } from "src/services/rpcErrors";
import {
  base64Decode,
  base64Encode,
  checkDataSize,
  createTransportSession,
  decryptVaultPayload,
  encryptVaultPayload,
  importRsaPublicKey,
  loadTransportKey,
  publicKeyPemToSpki,
  randomBytes,
  TransportKey,
  TransportPadding,
  unwrapFromTransport,
  VAULT_SALT_LENGTH,
  VaultCryptoInfo,
  VaultSecretInput,
  wrapForTransport,
} from "./vaultCrypto";

/** IPA error codes used here (ipalib/errors.py). */
const ENCODING_ERROR = 3001;
const NOT_FOUND = 4001;

export interface VaultTransferRpc {
  /** vaultconfig_show: DER transport certificate (base64), algorithms. */
  getConfig: () => Promise<{
    transportCert: string;
    wrappingSupportedAlgorithms?: string[];
  }>;
  /** vault_archive_internal (all values base64). */
  archive: (options: {
    sessionKey: string;
    vaultData: string;
    nonce: string;
    wrappingAlgo: string;
  }) => Promise<unknown>;
  /** vault_retrieve_internal (all values base64). */
  retrieve: (options: {
    sessionKey: string;
    wrappingAlgo: string;
  }) => Promise<{ vaultData: string; nonce: string }>;
  /** vault_mod_internal of the crypto attributes (salt base64, PEM). */
  mod?: (fields: {
    ipavaultsalt?: string;
    ipavaultpublickey?: string;
  }) => Promise<unknown>;
}

export const isEncodingError = (error: unknown) =>
  getRpcError(error)?.code === ENCODING_ERROR;

/** "No archived data." (or vault not found). */
export const isNotFoundError = (error: unknown) =>
  getRpcError(error)?.code === NOT_FOUND;

const PADDINGS: TransportPadding[] = ["pkcs1v15", "oaep"];

const withTransport = async <T>(
  rpc: VaultTransferRpc,
  attempt: (transport: TransportKey, padding: TransportPadding) => Promise<T>
): Promise<T> => {
  const config = await rpc.getConfig();
  const transport = await loadTransportKey(
    base64Decode(config.transportCert),
    config.wrappingSupportedAlgorithms
  );
  try {
    return await attempt(transport, PADDINGS[0]);
  } catch (error) {
    if (!isEncodingError(error)) throw error;
  }
  return attempt(transport, PADDINGS[1]);
};

/** Send an already built vault payload to the KRA. */
export const archivePayload = (
  rpc: VaultTransferRpc,
  payload: Uint8Array
): Promise<void> =>
  withTransport(rpc, async (transport, padding) => {
    const session = await createTransportSession(transport, padding);
    const { vaultData, nonce } = await wrapForTransport(session, payload);
    await rpc.archive({
      sessionKey: base64Encode(session.wrappedSessionKey),
      vaultData: base64Encode(vaultData),
      nonce: base64Encode(nonce),
      wrappingAlgo: transport.wrappingAlgo,
    });
  });

/** Vault payload (JSON bytes) from the KRA. */
export const retrievePayload = (rpc: VaultTransferRpc): Promise<Uint8Array> =>
  withTransport(rpc, async (transport, padding) => {
    const session = await createTransportSession(transport, padding);
    const response = await rpc.retrieve({
      sessionKey: base64Encode(session.wrappedSessionKey),
      wrappingAlgo: transport.wrappingAlgo,
    });
    return unwrapFromTransport(
      session,
      base64Decode(response.nonce),
      base64Decode(response.vaultData)
    );
  });

/** vault-retrieve: the secret of a vault. */
export const retrieveVaultSecret = async (
  rpc: VaultTransferRpc,
  vault: VaultCryptoInfo,
  secret: VaultSecretInput = {}
): Promise<Uint8Array> =>
  decryptVaultPayload(vault, await retrievePayload(rpc), secret);

/**
 * vault-archive: replace the secret of a vault. For symmetric vaults the
 * password is verified first by decrypting the current secret (unless the
 * vault holds no data yet), like the CLI without --override-password.
 */
export const archiveVaultSecret = async (
  rpc: VaultTransferRpc,
  vault: VaultCryptoInfo,
  data: Uint8Array,
  secret: VaultSecretInput = {},
  options: { verifyPassword?: boolean } = {}
): Promise<void> => {
  checkDataSize(data);
  if (vault.type === "symmetric" && options.verifyPassword !== false) {
    try {
      await retrieveVaultSecret(rpc, vault, secret);
    } catch (error) {
      if (!isNotFoundError(error)) throw error;
    }
  }
  const payload = await encryptVaultPayload(vault, data, secret);
  await archivePayload(rpc, payload);
};

/** New salt of a symmetric vault (vault_add / vault_mod of the CLI). */
export const newVaultSalt = (): Uint8Array => randomBytes(VAULT_SALT_LENGTH);

/** Validate a vault public key before it is stored (RSA, >= 2048 bits). */
export const validateVaultPublicKey = async (pem: string): Promise<void> => {
  await importRsaPublicKey(publicKeyPemToSpki(pem), "invalidPublicKey");
};

export type VaultKeyChange =
  | {
      type: "symmetric";
      /** Current password (not needed with `discard`). */
      oldPassword?: string;
      newPassword: string;
      /** Do not keep the stored secret (password unknown). */
      discard?: boolean;
    }
  | {
      type: "asymmetric";
      /** Current private key, PEM (not needed with `discard`). */
      oldPrivateKeyPem?: string;
      newPublicKeyPem: string;
      discard?: boolean;
    };

/**
 * vault-mod --change-password / --public-key-file: retrieve the secret with
 * the current credentials, store the new salt or public key, archive the
 * secret again with the new credentials. If archiving fails the previous
 * salt/public key is restored.
 */
export const changeVaultKey = async (
  rpc: VaultTransferRpc,
  vault: VaultCryptoInfo,
  change: VaultKeyChange
): Promise<void> => {
  if (!rpc.mod) throw new Error("vault_mod_internal is required");
  if (change.type !== vault.type) throw new Error("vault type mismatch");

  if (change.type === "asymmetric") {
    await validateVaultPublicKey(change.newPublicKeyPem);
  }

  let data = new Uint8Array(0);
  if (!change.discard) {
    const oldSecret: VaultSecretInput =
      change.type === "symmetric"
        ? { password: change.oldPassword ?? "" }
        : { privateKeyPem: change.oldPrivateKeyPem ?? "" };
    try {
      data = await retrieveVaultSecret(rpc, vault, oldSecret);
    } catch (error) {
      if (!isNotFoundError(error)) throw error;
    }
  }

  let newVault: VaultCryptoInfo;
  let revert: { ipavaultsalt?: string; ipavaultpublickey?: string };
  if (change.type === "symmetric") {
    const salt = newVaultSalt();
    newVault = { ...vault, salt };
    revert = { ipavaultsalt: base64Encode(vault.salt ?? new Uint8Array(0)) };
    await rpc.mod({ ipavaultsalt: base64Encode(salt) });
  } else {
    newVault = { ...vault, publicKeyPem: change.newPublicKeyPem };
    revert = { ipavaultpublickey: vault.publicKeyPem ?? "" };
    await rpc.mod({ ipavaultpublickey: change.newPublicKeyPem });
  }

  try {
    await archiveVaultSecret(
      rpc,
      newVault,
      data,
      change.type === "symmetric" ? { password: change.newPassword } : {},
      { verifyPassword: false }
    );
  } catch (error) {
    try {
      await rpc.mod(revert);
    } catch {
      // keep the original error
    }
    throw error;
  }
};
