/// <reference lib="es2020.bigint" />
/**
 * Browser-side vault cryptography: the same formats as the IPA CLI
 * (ipaclient/plugins/vault.py), so that secrets archived in the web UI can
 * be retrieved with `ipa vault-retrieve` and the other way round.
 *
 * Two independent layers:
 *
 * 1. Vault payload (what the KRA stores). A JSON document
 *    `{"data": b64(D)[, "encrypted_key": b64(K)]}` where D is
 *    - standard:   the secret itself,
 *    - symmetric:  a Fernet token of the secret; the Fernet key is
 *                  PBKDF2-HMAC-SHA256(password, ipavaultsalt, 100000, 32),
 *    - asymmetric: a Fernet token under a random key R; K is
 *                  RSA-OAEP-SHA256(ipavaultpublickey, base64(R)).
 *    The password and the private key never leave the browser.
 *
 * 2. Transport to the KRA (vault_archive_internal / vault_retrieve_internal).
 *    A fresh random AES-128 session key (wrapping algorithm `aes-128-cbc`,
 *    random 16 byte nonce/IV, PKCS#7 padding) encrypts the payload; the
 *    session key is wrapped with the RSA public key of the KRA transport
 *    certificate (`vaultconfig_show`). Like the CLI we first use RSAES-
 *    PKCS1-v1_5 (the default of a non-FIPS KRA) and fall back to RSA-OAEP
 *    (SHA-256) when the server answers with an EncodingError (FIPS KRA,
 *    `keyWrap.useOAEP=true`).
 *
 * Why this is safe to do in the browser:
 * - All symmetric primitives, OAEP, PBKDF2, HMAC and the random numbers come
 *   from WebCrypto (`crypto.subtle`, `crypto.getRandomValues`); HMAC tags are
 *   checked with `subtle.verify` (constant time) before anything is
 *   decrypted, so there is no padding oracle on our side.
 * - WebCrypto has no RSAES-PKCS1-v1_5 encryption, which a default KRA
 *   requires. It is implemented below with BigInt. This is only the
 *   *public-key* operation (c = m^e mod n) on a random, single-use session
 *   key; no private key is involved, the exponent is public, and the
 *   padding string uses `crypto.getRandomValues` (non-zero octets, at least
 *   8, RFC 8017 7.2.1). Timing differences of BigInt arithmetic could at
 *   most leak information about that one session key to code that already
 *   runs inside the page (and could read the secret directly). Padding
 *   oracle attacks (Bleichenbacher/Marvin) target the decrypting party (the
 *   KRA), which the CLI exposes the same way.
 * - The transport certificate is fetched from the IPA server over the
 *   authenticated HTTPS session, exactly like the CLI does.
 * - Only `aes-128-cbc` transport wrapping is supported (3DES is not in
 *   WebCrypto); servers that only offer 3DES are refused.
 * - Limits: 1 MiB of data (MAX_VAULT_DATA_SIZE of the CLI); JavaScript
 *   cannot wipe strings, so secrets live in memory until garbage collected.
 *   Nothing is written to browser storage or the Redux store.
 */

export const VAULT_WRAPPING_AES128_CBC = "aes-128-cbc";
/** Same limit as the CLI (ipaclient/plugins/vault.py MAX_VAULT_DATA_SIZE). */
export const MAX_VAULT_DATA_SIZE = 2 ** 20;
export const VAULT_PBKDF2_ITERATIONS = 100000;
export const VAULT_SALT_LENGTH = 16;
/** Smallest transport/vault RSA key accepted. */
const MIN_RSA_BITS = 2048;

export type VaultCryptoErrorCode =
  | "noWebCrypto"
  | "invalidCertificate"
  | "unsupportedKey"
  | "invalidPublicKey"
  | "privateKeyGiven"
  | "invalidPrivateKey"
  | "encryptedPrivateKey"
  | "invalidCredentials"
  | "invalidData"
  | "dataTooLarge"
  | "unsupportedWrapping"
  | "missingSalt"
  | "missingPublicKey";

/** Error with a stable code (translated by the UI: vaults:crypto.<code>). */
export class VaultCryptoError extends Error {
  code: VaultCryptoErrorCode;
  constructor(code: VaultCryptoErrorCode, message?: string) {
    super(message ?? code);
    this.name = "VaultCryptoError";
    this.code = code;
  }
}

export const isVaultCryptoError = (e: unknown): e is VaultCryptoError =>
  e instanceof VaultCryptoError ||
  (typeof e === "object" &&
    e !== null &&
    (e as { name?: unknown }).name === "VaultCryptoError" &&
    typeof (e as { code?: unknown }).code === "string");

const subtle = (): SubtleCrypto => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new VaultCryptoError("noWebCrypto");
  return s;
};

/** Cryptographically secure random bytes. */
export const randomBytes = (length: number): Uint8Array => {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj?.getRandomValues) throw new VaultCryptoError("noWebCrypto");
  const out = new Uint8Array(length);
  // getRandomValues is limited to 65536 bytes per call
  for (let i = 0; i < length; i += 65536) {
    cryptoObj.getRandomValues(out.subarray(i, Math.min(length, i + 65536)));
  }
  return out;
};

/* ------------------------------------------------------------------ */
/* Bytes, text, base64                                                 */
/* ------------------------------------------------------------------ */

export const concatBytes = (...parts: Uint8Array[]): Uint8Array => {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
};

export const utf8Encode = (text: string): Uint8Array =>
  new TextEncoder().encode(text);

/** Strict UTF-8 decoding (throws on invalid input). */
export const utf8Decode = (bytes: Uint8Array): string =>
  new TextDecoder("utf-8", { fatal: true }).decode(bytes);

/** Text if `bytes` is valid UTF-8 without control characters, else null. */
export const bytesAsText = (bytes: Uint8Array): string | null => {
  let text: string;
  try {
    text = utf8Decode(bytes);
  } catch {
    return null;
  }
  // eslint-disable-next-line no-control-regex
  return /[\u0000-\u0008\u000e-\u001f\u007f]/.test(text) ? null : text;
};

/** Standard base64 (with padding). */
export const base64Encode = (bytes: Uint8Array): string => {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...Array.from(bytes.subarray(i, i + chunk)));
  }
  return btoa(binary);
};

/** URL-safe base64 with padding (Python base64.urlsafe_b64encode). */
export const base64UrlEncode = (bytes: Uint8Array): string =>
  base64Encode(bytes).replace(/\+/g, "-").replace(/\//g, "_");

/**
 * Decode standard or URL-safe base64 (whitespace and missing padding are
 * accepted). Throws VaultCryptoError("invalidData") on bad input.
 */
export const base64Decode = (text: string): Uint8Array => {
  let s = text.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s)) {
    throw new VaultCryptoError("invalidData", "invalid base64");
  }
  s = s.replace(/=+$/, "");
  if (s.length % 4 === 1) {
    throw new VaultCryptoError("invalidData", "invalid base64 length");
  }
  s += "=".repeat((4 - (s.length % 4)) % 4);
  const binary = atob(s);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
};

/* ------------------------------------------------------------------ */
/* DER / PEM                                                           */
/* ------------------------------------------------------------------ */

interface Tlv {
  tag: number;
  /** Offset of the first byte of the TLV (tag). */
  start: number;
  /** Offset of the first value byte. */
  valueStart: number;
  /** Offset after the last value byte. */
  end: number;
}

const readTlv = (der: Uint8Array, offset: number, limit: number): Tlv => {
  if (offset + 2 > limit) throw new VaultCryptoError("invalidData", "DER");
  const tag = der[offset];
  let length = der[offset + 1];
  let pos = offset + 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4 || pos + count > limit) {
      throw new VaultCryptoError("invalidData", "DER length");
    }
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + der[pos + i];
    pos += count;
  }
  if (pos + length > limit) {
    throw new VaultCryptoError("invalidData", "DER truncated");
  }
  return { tag, start: offset, valueStart: pos, end: pos + length };
};

const derLength = (length: number): Uint8Array => {
  if (length < 0x80) return Uint8Array.of(length);
  const bytes: number[] = [];
  for (let l = length; l > 0; l = Math.floor(l / 256)) bytes.unshift(l & 0xff);
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
};

const derTlv = (tag: number, value: Uint8Array): Uint8Array =>
  concatBytes(Uint8Array.of(tag), derLength(value.length), value);

/** AlgorithmIdentifier { rsaEncryption, NULL } */
const RSA_ALGORITHM_IDENTIFIER = Uint8Array.of(
  0x30,
  0x0d,
  0x06,
  0x09,
  0x2a,
  0x86,
  0x48,
  0x86,
  0xf7,
  0x0d,
  0x01,
  0x01,
  0x01,
  0x05,
  0x00
);

/**
 * SubjectPublicKeyInfo (DER) of an X.509 certificate (DER):
 * Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version OPTIONAL,
 * serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo,
 * ... }, ... }
 */
export const extractSpkiFromCertificate = (certDer: Uint8Array): Uint8Array => {
  try {
    const cert = readTlv(certDer, 0, certDer.length);
    if (cert.tag !== 0x30) throw new Error("certificate");
    const tbs = readTlv(certDer, cert.valueStart, cert.end);
    if (tbs.tag !== 0x30) throw new Error("tbsCertificate");
    let pos = tbs.valueStart;
    let field = readTlv(certDer, pos, tbs.end);
    if (field.tag === 0xa0) {
      // explicit version
      pos = field.end;
      field = readTlv(certDer, pos, tbs.end);
    }
    const expected = [0x02, 0x30, 0x30, 0x30, 0x30]; // serial .. subject
    for (const tag of expected) {
      if (field.tag !== tag) throw new Error("tbs field");
      pos = field.end;
      field = readTlv(certDer, pos, tbs.end);
    }
    if (field.tag !== 0x30) throw new Error("spki");
    return certDer.slice(field.start, field.end);
  } catch (e) {
    if (e instanceof VaultCryptoError && e.code !== "invalidData") throw e;
    throw new VaultCryptoError("invalidCertificate");
  }
};

export interface PemBlock {
  label: string;
  der: Uint8Array;
  /** The block has encryption headers (traditional OpenSSL format). */
  encrypted: boolean;
}

/** All PEM blocks of a text. */
export const parsePem = (text: string): PemBlock[] => {
  const blocks: PemBlock[] = [];
  const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) {
    const body = match[2];
    const encrypted = /Proc-Type:\s*4,ENCRYPTED/i.test(body);
    const base64 = body
      .split(/\r?\n/)
      .filter((line) => !line.includes(":"))
      .join("");
    blocks.push({
      label: match[1],
      der: encrypted ? new Uint8Array(0) : base64Decode(base64),
      encrypted,
    });
  }
  return blocks;
};

const rsaOaepParams = { name: "RSA-OAEP", hash: "SHA-256" };

/**
 * SPKI (DER) of a PEM public key ("PUBLIC KEY" or PKCS#1 "RSA PUBLIC KEY").
 * Refuses private keys, like the CLI ("prevent users from accidentally
 * sending a private key to the server").
 */
export const publicKeyPemToSpki = (pem: string): Uint8Array => {
  if (/PRIVATE KEY-----/.test(pem)) {
    throw new VaultCryptoError("privateKeyGiven");
  }
  let blocks: PemBlock[];
  try {
    blocks = parsePem(pem);
  } catch {
    throw new VaultCryptoError("invalidPublicKey");
  }
  const spki = blocks.find((b) => b.label === "PUBLIC KEY");
  if (spki) return spki.der;
  const pkcs1 = blocks.find((b) => b.label === "RSA PUBLIC KEY");
  if (pkcs1) {
    return derTlv(
      0x30,
      concatBytes(
        RSA_ALGORITHM_IDENTIFIER,
        derTlv(0x03, concatBytes(Uint8Array.of(0), pkcs1.der))
      )
    );
  }
  throw new VaultCryptoError("invalidPublicKey");
};

/** PKCS#8 (DER) of a PEM private key ("PRIVATE KEY" or "RSA PRIVATE KEY"). */
export const privateKeyPemToPkcs8 = (pem: string): Uint8Array => {
  if (/BEGIN ENCRYPTED PRIVATE KEY/.test(pem)) {
    throw new VaultCryptoError("encryptedPrivateKey");
  }
  let blocks: PemBlock[];
  try {
    blocks = parsePem(pem);
  } catch {
    throw new VaultCryptoError("invalidPrivateKey");
  }
  const block = blocks.find(
    (b) => b.label === "PRIVATE KEY" || b.label === "RSA PRIVATE KEY"
  );
  if (!block) throw new VaultCryptoError("invalidPrivateKey");
  if (block.encrypted) throw new VaultCryptoError("encryptedPrivateKey");
  if (block.label === "PRIVATE KEY") return block.der;
  return derTlv(
    0x30,
    concatBytes(
      Uint8Array.of(0x02, 0x01, 0x00),
      RSA_ALGORITHM_IDENTIFIER,
      derTlv(0x04, block.der)
    )
  );
};

/* ------------------------------------------------------------------ */
/* RSA                                                                 */
/* ------------------------------------------------------------------ */

interface RsaPublicKey {
  n: bigint;
  e: bigint;
  /** Modulus length in bytes. */
  k: number;
  oaepKey: CryptoKey;
}

const bytesToBigInt = (bytes: Uint8Array): bigint => {
  let value = BigInt(0);
  const eight = BigInt(8);
  for (const b of bytes) value = (value << eight) | BigInt(b);
  return value;
};

const bigIntToBytes = (value: bigint, length: number): Uint8Array => {
  const out = new Uint8Array(length);
  const eight = BigInt(8);
  const mask = BigInt(0xff);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & mask);
    v >>= eight;
  }
  if (v !== BigInt(0)) throw new VaultCryptoError("invalidData", "I2OSP");
  return out;
};

const modPow = (base: bigint, exponent: bigint, modulus: bigint): bigint => {
  const zero = BigInt(0);
  const one = BigInt(1);
  let result = one;
  let b = base % modulus;
  let e = exponent;
  while (e > zero) {
    if (e & one) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= one;
  }
  return result;
};

/** Import an RSA public key (SPKI) for OAEP and read its modulus/exponent. */
export const importRsaPublicKey = async (
  spki: Uint8Array,
  invalidCode: VaultCryptoErrorCode = "unsupportedKey"
): Promise<RsaPublicKey> => {
  let oaepKey: CryptoKey;
  let jwk: JsonWebKey;
  try {
    oaepKey = await subtle().importKey("spki", spki, rsaOaepParams, true, [
      "encrypt",
    ]);
    jwk = await subtle().exportKey("jwk", oaepKey);
  } catch (e) {
    if (e instanceof VaultCryptoError) throw e;
    throw new VaultCryptoError(invalidCode);
  }
  if (!jwk.n || !jwk.e) throw new VaultCryptoError(invalidCode);
  const nBytes = base64Decode(jwk.n);
  const n = bytesToBigInt(nBytes);
  const e = bytesToBigInt(base64Decode(jwk.e));
  const bits = n.toString(2).length;
  if (bits < MIN_RSA_BITS || e < BigInt(3) || (e & BigInt(1)) === BigInt(0)) {
    throw new VaultCryptoError(invalidCode);
  }
  return { n, e, k: Math.ceil(bits / 8), oaepKey };
};

/** RSAES-PKCS1-v1_5 encryption (RFC 8017, 7.2.1). */
export const rsaPkcs1v15Encrypt = (
  key: Pick<RsaPublicKey, "n" | "e" | "k">,
  message: Uint8Array
): Uint8Array => {
  const { n, e, k } = key;
  if (message.length > k - 11) {
    throw new VaultCryptoError("invalidData", "message too long");
  }
  const ps = randomBytes(k - message.length - 3);
  for (let i = 0; i < ps.length; i++) {
    while (ps[i] === 0) ps[i] = randomBytes(1)[0];
  }
  const em = concatBytes(
    Uint8Array.of(0x00, 0x02),
    ps,
    Uint8Array.of(0x00),
    message
  );
  const c = modPow(bytesToBigInt(em), e, n);
  return bigIntToBytes(c, k);
};

export const rsaOaepEncrypt = async (
  key: CryptoKey,
  message: Uint8Array
): Promise<Uint8Array> =>
  new Uint8Array(await subtle().encrypt(rsaOaepParams, key, message));

/* ------------------------------------------------------------------ */
/* AES-CBC, HMAC, PBKDF2, Fernet                                       */
/* ------------------------------------------------------------------ */

const importAesCbc = (raw: Uint8Array, usage: KeyUsage) =>
  subtle().importKey("raw", raw, { name: "AES-CBC" }, false, [usage]);

/** AES-CBC with PKCS#7 padding. */
export const aesCbcEncrypt = async (
  rawKey: Uint8Array,
  iv: Uint8Array,
  data: Uint8Array
): Promise<Uint8Array> =>
  new Uint8Array(
    await subtle().encrypt(
      { name: "AES-CBC", iv },
      await importAesCbc(rawKey, "encrypt"),
      data
    )
  );

export const aesCbcDecrypt = async (
  rawKey: Uint8Array,
  iv: Uint8Array,
  data: Uint8Array
): Promise<Uint8Array> => {
  try {
    return new Uint8Array(
      await subtle().decrypt(
        { name: "AES-CBC", iv },
        await importAesCbc(rawKey, "decrypt"),
        data
      )
    );
  } catch {
    throw new VaultCryptoError("invalidData", "AES-CBC");
  }
};

const importHmac = (raw: Uint8Array, usage: KeyUsage) =>
  subtle().importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, [
    usage,
  ]);

/**
 * Key of a symmetric vault:
 * PBKDF2-HMAC-SHA256(password, salt, 100000 iterations, 32 bytes)
 * (ipaclient generate_symmetric_key; its base64 is the Fernet key).
 */
export const deriveVaultKey = async (
  password: string,
  salt: Uint8Array
): Promise<Uint8Array> => {
  const base = await subtle().importKey(
    "raw",
    utf8Encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await subtle().deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations: VAULT_PBKDF2_ITERATIONS,
    },
    base,
    256
  );
  return new Uint8Array(bits);
};

const FERNET_VERSION = 0x80;

/**
 * Fernet token (cryptography.fernet, spec
 * https://github.com/fernet/spec): base64url(0x80 | ts | iv | ct | hmac),
 * returned as ASCII bytes. `key` is the raw 32 byte Fernet key
 * (16 bytes signing key, 16 bytes AES-128 key).
 */
export const fernetEncrypt = async (
  key: Uint8Array,
  data: Uint8Array,
  options: { iv?: Uint8Array; timestamp?: number } = {}
): Promise<Uint8Array> => {
  if (key.length !== 32) throw new VaultCryptoError("invalidData", "key");
  const iv = options.iv ?? randomBytes(16);
  const timestamp = options.timestamp ?? Math.floor(Date.now() / 1000);
  const ciphertext = await aesCbcEncrypt(key.subarray(16), iv, data);
  const header = new Uint8Array(9);
  header[0] = FERNET_VERSION;
  const view = new DataView(header.buffer);
  view.setUint32(1, Math.floor(timestamp / 2 ** 32));
  view.setUint32(5, timestamp >>> 0);
  const signed = concatBytes(header, iv, ciphertext);
  const hmac = new Uint8Array(
    await subtle().sign(
      "HMAC",
      await importHmac(key.subarray(0, 16), "sign"),
      signed
    )
  );
  return utf8Encode(base64UrlEncode(concatBytes(signed, hmac)));
};

/**
 * Decrypt a Fernet token (ASCII bytes). Any failure (bad token, wrong key)
 * is reported as "invalidCredentials", like the CLI ("Invalid credentials").
 */
export const fernetDecrypt = async (
  key: Uint8Array,
  token: Uint8Array
): Promise<Uint8Array> => {
  let raw: Uint8Array;
  try {
    raw = base64Decode(new TextDecoder().decode(token));
  } catch {
    throw new VaultCryptoError("invalidCredentials");
  }
  // version(1) + timestamp(8) + iv(16) + at least one block(16) + hmac(32)
  if (key.length !== 32 || raw.length < 73 || raw[0] !== FERNET_VERSION) {
    throw new VaultCryptoError("invalidCredentials");
  }
  const signed = raw.subarray(0, raw.length - 32);
  const hmac = raw.subarray(raw.length - 32);
  const valid = await subtle().verify(
    "HMAC",
    await importHmac(key.subarray(0, 16), "verify"),
    hmac,
    signed
  );
  if (!valid) throw new VaultCryptoError("invalidCredentials");
  try {
    return await aesCbcDecrypt(
      key.subarray(16),
      signed.subarray(9, 25),
      signed.subarray(25)
    );
  } catch {
    throw new VaultCryptoError("invalidCredentials");
  }
};

/* ------------------------------------------------------------------ */
/* Vault payload                                                       */
/* ------------------------------------------------------------------ */

export type VaultTypeName = "standard" | "symmetric" | "asymmetric";

/** What the payload layer needs to know about a vault. */
export interface VaultCryptoInfo {
  type: VaultTypeName;
  /** ipavaultsalt (symmetric). */
  salt?: Uint8Array;
  /** ipavaultpublickey: PEM text (asymmetric). */
  publicKeyPem?: string;
}

/** Password (symmetric) or PEM private key (asymmetric retrieve). */
export interface VaultSecretInput {
  password?: string;
  privateKeyPem?: string;
}

export const checkDataSize = (data: Uint8Array) => {
  if (data.length > MAX_VAULT_DATA_SIZE) {
    throw new VaultCryptoError("dataTooLarge");
  }
};

/** JSON payload stored in the KRA (before transport wrapping). */
export const encryptVaultPayload = async (
  vault: VaultCryptoInfo,
  data: Uint8Array,
  secret: VaultSecretInput = {}
): Promise<Uint8Array> => {
  checkDataSize(data);
  const payload: { data: string; encrypted_key?: string } = { data: "" };
  if (vault.type === "standard") {
    payload.data = base64Encode(data);
  } else if (vault.type === "symmetric") {
    if (!vault.salt || vault.salt.length === 0) {
      throw new VaultCryptoError("missingSalt");
    }
    const key = await deriveVaultKey(secret.password ?? "", vault.salt);
    payload.data = base64Encode(await fernetEncrypt(key, data));
  } else {
    if (!vault.publicKeyPem) throw new VaultCryptoError("missingPublicKey");
    const { oaepKey } = await importRsaPublicKey(
      publicKeyPemToSpki(vault.publicKeyPem),
      "invalidPublicKey"
    );
    const rawKey = randomBytes(32);
    // like the CLI, RSA-OAEP encrypts the base64 text of the Fernet key
    const encryptedKey = await rsaOaepEncrypt(
      oaepKey,
      utf8Encode(base64Encode(rawKey))
    );
    payload.data = base64Encode(await fernetEncrypt(rawKey, data));
    payload.encrypted_key = base64Encode(encryptedKey);
  }
  return utf8Encode(JSON.stringify(payload));
};

/** Secret from the JSON payload retrieved from the KRA. */
export const decryptVaultPayload = async (
  vault: VaultCryptoInfo,
  json: Uint8Array,
  secret: VaultSecretInput = {}
): Promise<Uint8Array> => {
  let payload: { data?: unknown; encrypted_key?: unknown };
  try {
    payload = JSON.parse(utf8Decode(json));
  } catch {
    throw new VaultCryptoError("invalidData", "payload");
  }
  if (typeof payload?.data !== "string") {
    throw new VaultCryptoError("invalidData", "payload");
  }
  const data = base64Decode(payload.data);
  if (vault.type === "standard") return data;
  if (vault.type === "symmetric") {
    if (!vault.salt || vault.salt.length === 0) {
      throw new VaultCryptoError("missingSalt");
    }
    const key = await deriveVaultKey(secret.password ?? "", vault.salt);
    return fernetDecrypt(key, data);
  }
  if (typeof payload.encrypted_key !== "string") {
    throw new VaultCryptoError("invalidData", "encrypted_key");
  }
  let privateKey: CryptoKey;
  try {
    privateKey = await subtle().importKey(
      "pkcs8",
      privateKeyPemToPkcs8(secret.privateKeyPem ?? ""),
      rsaOaepParams,
      false,
      ["decrypt"]
    );
  } catch (e) {
    if (isVaultCryptoError(e)) throw e;
    throw new VaultCryptoError("invalidPrivateKey");
  }
  let keyText: Uint8Array;
  try {
    keyText = new Uint8Array(
      await subtle().decrypt(
        rsaOaepParams,
        privateKey,
        base64Decode(payload.encrypted_key)
      )
    );
  } catch {
    throw new VaultCryptoError("invalidCredentials");
  }
  let rawKey: Uint8Array;
  try {
    rawKey = base64Decode(new TextDecoder().decode(keyText));
  } catch {
    throw new VaultCryptoError("invalidCredentials");
  }
  return fernetDecrypt(rawKey, data);
};

/* ------------------------------------------------------------------ */
/* Transport to/from the KRA                                           */
/* ------------------------------------------------------------------ */

export type TransportPadding = "pkcs1v15" | "oaep";

/** Transport key of the KRA (from vaultconfig_show). */
export interface TransportKey extends RsaPublicKey {
  /** Session key wrapping algorithm to request (`wrapping_algo`). */
  wrappingAlgo: typeof VAULT_WRAPPING_AES128_CBC;
}

/**
 * Transport key from the vaultconfig_show result: the DER certificate and
 * the server's wrapping algorithms (older servers without the list only
 * support 3DES, which WebCrypto lacks).
 */
export const loadTransportKey = async (
  transportCertDer: Uint8Array,
  supportedAlgorithms: string[] | undefined
): Promise<TransportKey> => {
  if (!(supportedAlgorithms ?? []).includes(VAULT_WRAPPING_AES128_CBC)) {
    throw new VaultCryptoError("unsupportedWrapping");
  }
  const key = await importRsaPublicKey(
    extractSpkiFromCertificate(transportCertDer)
  );
  return { ...key, wrappingAlgo: VAULT_WRAPPING_AES128_CBC };
};

/** A single-use session key wrapped for the KRA. */
export interface TransportSession {
  /** Raw AES-128 key (kept only in memory). */
  sessionKey: Uint8Array;
  /** `session_key` option. */
  wrappedSessionKey: Uint8Array;
}

export const createTransportSession = async (
  transport: TransportKey,
  padding: TransportPadding
): Promise<TransportSession> => {
  const sessionKey = randomBytes(16);
  const wrappedSessionKey =
    padding === "pkcs1v15"
      ? rsaPkcs1v15Encrypt(transport, sessionKey)
      : await rsaOaepEncrypt(transport.oaepKey, sessionKey);
  return { sessionKey, wrappedSessionKey };
};

/** `vault_data` and `nonce` of vault_archive_internal. */
export const wrapForTransport = async (
  session: TransportSession,
  payload: Uint8Array
): Promise<{ vaultData: Uint8Array; nonce: Uint8Array }> => {
  const nonce = randomBytes(16);
  const vaultData = await aesCbcEncrypt(session.sessionKey, nonce, payload);
  return { vaultData, nonce };
};

/** Payload from the vault_retrieve_internal result. */
export const unwrapFromTransport = (
  session: TransportSession,
  nonce: Uint8Array,
  vaultData: Uint8Array
): Promise<Uint8Array> => aesCbcDecrypt(session.sessionKey, nonce, vaultData);
