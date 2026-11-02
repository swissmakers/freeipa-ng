/**
 * Helpers of the "cas-profiles" area: certificate authorities (`ca_*`) and
 * certificate profiles (`certprofile_*`).
 *
 * The UI is CA-backend agnostic: profile configurations are handled as raw
 * text (validated by the server), certificates as base64 DER as returned by
 * the IPA API.
 */

/** Name of IPA's own CA (ipalib.constants.IPA_CA_CN). */
export const IPA_CA_CN = "ipa";

/** The IPA CA cannot be renamed, disabled or deleted (ca plugin). */
export const isMainCa = (cn: string) => cn.toLowerCase() === IPA_CA_CN;

/** Profile ID syntax of the certprofile plugin ("PROFILE ID SYNTAX"). */
export const PROFILE_ID_PATTERN = /^[a-zA-Z]\w*$/;

export const isValidProfileId = (value: string) =>
  PROFILE_ID_PATTERN.test(value);

/** Adds `names` to / removes them from a selection of object names. */
export const updateSelection = (
  selected: string[],
  names: string[],
  isSelected: boolean
) =>
  isSelected
    ? [...selected, ...names.filter((n) => selected.indexOf(n) === -1)]
    : selected.filter((n) => names.indexOf(n) === -1);

// ---------------------------------------------------------------------------
// API values

/** First value of a multi-valued API attribute as string ("" if missing). */
export const firstValue = (value: unknown): string => {
  const single = Array.isArray(value) ? value[0] : value;
  if (single === undefined || single === null) return "";
  return String(single);
};

/** Boolean API attribute: `[true]`, `["TRUE"]`, `true`, ... */
export const toBoolean = (value: unknown): boolean => {
  const single = Array.isArray(value) ? value[0] : value;
  if (typeof single === "boolean") return single;
  return String(single).toLowerCase() === "true";
};

/**
 * Base64 text of a binary API value: the JSON-RPC API encodes bytes as
 * `{"__base64__": "..."}`; some commands return plain base64 strings.
 */
export const base64Of = (value: unknown): string | undefined => {
  const single = Array.isArray(value) ? value[0] : value;
  if (typeof single === "string") return single;
  if (
    typeof single === "object" &&
    single !== null &&
    typeof (single as { __base64__?: unknown }).__base64__ === "string"
  ) {
    return (single as { __base64__: string }).__base64__;
  }
  return undefined;
};

const base64ToBytes = (b64: string): Uint8Array => {
  const binary = atob(b64.replace(/\s+/g, ""));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
};

const utf8Decode = (bytes: Uint8Array): string => {
  if (typeof TextDecoder !== "undefined") {
    return new TextDecoder("utf-8").decode(bytes);
  }
  let binary = "";
  bytes.forEach((b) => (binary += String.fromCharCode(b)));
  return decodeURIComponent(escape(binary));
};

/**
 * Raw profile configuration of `certprofile_show --out`: bytes (base64) or,
 * should a CA backend return text, the text itself.
 */
export const profileConfigText = (value: unknown): string => {
  if (typeof value === "string") return value;
  const b64 = base64Of(value);
  return b64 === undefined ? "" : utf8Decode(base64ToBytes(b64));
};

/** Base64 DER certificate -> PEM. */
export const derToPem = (b64: string): string => {
  const clean = b64.replace(/\s+/g, "");
  const lines = clean.match(/.{1,64}/g) ?? [];
  return [
    "-----BEGIN CERTIFICATE-----",
    ...lines,
    "-----END CERTIFICATE-----",
    "",
  ].join("\n");
};

/** `attributelevelrights` (show --rights): may the user write `attr`? */
export const canWrite = (
  rights: Record<string, string> | undefined,
  attr: string
): boolean => {
  if (!rights) return true; // unknown: let the server decide
  const value = rights[attr] ?? rights["*"];
  if (typeof value === "string") return value.indexOf("w") !== -1;
  // legacy w_if_no_aci: writable object class -> writable attribute
  const oc = rights["objectclass"];
  return typeof oc === "string" && oc.indexOf("w") !== -1;
};

// ---------------------------------------------------------------------------
// Entities

export interface CertificateAuthority {
  enabled?: boolean;
  cn: string;
  description: string;
  ipacaid: string;
  ipacaissuerdn: string;
  ipacasubjectdn: string;
  ipacarandomserialnumberversion: string;
  /** Base64 DER of the CA certificate (ca_show). */
  certificate?: string;
  /** Base64 DER certificates of the chain (ca_show --chain / --all). */
  certificateChain: string[];
  attributelevelrights?: Record<string, string>;
}

export const apiToCertificateAuthority = (
  entry: Record<string, unknown>
): CertificateAuthority => {
  const chain = entry.certificate_chain;
  return {
    cn: firstValue(entry.cn),
    description: firstValue(entry.description),
    enabled: entry.enabled === undefined ? undefined : toBoolean(entry.enabled),
    ipacaid: firstValue(entry.ipacaid),
    ipacaissuerdn: firstValue(entry.ipacaissuerdn),
    ipacasubjectdn: firstValue(entry.ipacasubjectdn),
    ipacarandomserialnumberversion: firstValue(
      entry.ipacarandomserialnumberversion
    ),
    certificate: base64Of(entry.certificate),
    certificateChain: Array.isArray(chain)
      ? chain
          .map((item) => base64Of(item))
          .filter((b64): b64 is string => b64 !== undefined)
      : [],
    attributelevelrights: entry.attributelevelrights as
      | Record<string, string>
      | undefined,
  };
};

export interface CertProfile {
  cn: string;
  description: string;
  ipacertprofilestoreissued: boolean;
  attributelevelrights?: Record<string, string>;
}

export const apiToCertProfile = (
  entry: Record<string, unknown>
): CertProfile => ({
  cn: firstValue(entry.cn),
  description: firstValue(entry.description),
  ipacertprofilestoreissued: toBoolean(entry.ipacertprofilestoreissued),
  attributelevelrights: entry.attributelevelrights as
    | Record<string, string>
    | undefined,
});

// ---------------------------------------------------------------------------
// Files

/** Let the browser save `text` as a file. */
export const downloadTextFile = (
  filename: string,
  text: string,
  mimeType = "text/plain"
) => {
  const blob = new Blob([text], { type: `${mimeType};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.style.display = "none";
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
};

/** File name for a downloaded object (no path separators or spaces). */
export const safeFileName = (name: string) =>
  name.replace(/[^A-Za-z0-9._-]+/g, "_") || "download";

// ---------------------------------------------------------------------------
// X.509 (display only): a minimal DER reader for the CA certificate details

export interface CertificateSummary {
  serialNumber: string;
  issuer: string;
  subject: string;
  notBefore?: Date;
  notAfter?: Date;
}

interface DerNode {
  tag: number;
  start: number; // first content byte
  end: number; // after the last content byte
}

const readNode = (bytes: Uint8Array, offset: number): DerNode => {
  const tag = bytes[offset];
  let length = bytes[offset + 1];
  let start = offset + 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4) throw new Error("unsupported DER length");
    length = 0;
    for (let i = 0; i < count; i++) {
      length = length * 256 + bytes[start + i];
    }
    start += count;
  }
  const end = start + length;
  if (tag === undefined || end > bytes.length) throw new Error("bad DER");
  return { tag, start, end };
};

const children = (bytes: Uint8Array, node: DerNode): DerNode[] => {
  const result: DerNode[] = [];
  let offset = node.start;
  while (offset < node.end) {
    const child = readNode(bytes, offset);
    result.push(child);
    offset = child.end;
  }
  return result;
};

const ATTRIBUTE_NAMES: Record<string, string> = {
  "2.5.4.3": "CN",
  "2.5.4.4": "SN",
  "2.5.4.5": "serialNumber",
  "2.5.4.6": "C",
  "2.5.4.7": "L",
  "2.5.4.8": "ST",
  "2.5.4.9": "STREET",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
  "2.5.4.12": "title",
  "2.5.4.42": "GN",
  "0.9.2342.19200300.100.1.1": "UID",
  "0.9.2342.19200300.100.1.25": "DC",
  "1.2.840.113549.1.9.1": "E",
};

const decodeOid = (bytes: Uint8Array, node: DerNode): string => {
  const parts: number[] = [];
  let value = 0;
  for (let i = node.start; i < node.end; i++) {
    value = value * 128 + (bytes[i] & 0x7f);
    if (!(bytes[i] & 0x80)) {
      if (parts.length === 0) {
        const first = value < 80 ? Math.floor(value / 40) : 2;
        parts.push(first, value - first * 40);
      } else {
        parts.push(value);
      }
      value = 0;
    }
  }
  return parts.join(".");
};

const decodeString = (bytes: Uint8Array, node: DerNode): string => {
  const content = bytes.subarray(node.start, node.end);
  switch (node.tag) {
    case 0x1e: {
      // BMPString (UTF-16BE)
      let text = "";
      for (let i = 0; i + 1 < content.length; i += 2) {
        text += String.fromCharCode(content[i] * 256 + content[i + 1]);
      }
      return text;
    }
    case 0x0c: // UTF8String
      return utf8Decode(content);
    default: {
      // Printable, IA5, Teletex, Visible: single byte characters
      let text = "";
      content.forEach((b) => (text += String.fromCharCode(b)));
      return text;
    }
  }
};

const escapeDnValue = (value: string) =>
  value.replace(/([,+"\\<>;=])/g, "\\$1");

/** Name -> "CN=...,O=..." (RFC 4514 order, like IPA displays DNs). */
const decodeName = (bytes: Uint8Array, node: DerNode): string =>
  children(bytes, node)
    .map((rdn) =>
      children(bytes, rdn)
        .map((ava) => {
          const [oid, value] = children(bytes, ava);
          const id = decodeOid(bytes, oid);
          return `${ATTRIBUTE_NAMES[id] ?? id}=${escapeDnValue(
            decodeString(bytes, value)
          )}`;
        })
        .join("+")
    )
    .reverse()
    .join(",");

const decodeTime = (bytes: Uint8Array, node: DerNode): Date | undefined => {
  const text = decodeString(bytes, node);
  const match =
    node.tag === 0x17
      ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(text)
      : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z$/.exec(text);
  if (!match) return undefined;
  let year = Number(match[1]);
  if (node.tag === 0x17) year += year < 50 ? 2000 : 1900;
  return new Date(
    Date.UTC(
      year,
      Number(match[2]) - 1,
      Number(match[3]),
      Number(match[4]),
      Number(match[5]),
      Number(match[6] ?? "0")
    )
  );
};

const toHex = (bytes: Uint8Array, separator = "") =>
  Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
    .join(separator);

/**
 * Subject, issuer, serial number and validity of a base64 DER certificate,
 * or undefined if it cannot be parsed.
 */
export const parseCertificate = (
  b64: string
): CertificateSummary | undefined => {
  try {
    const bytes = base64ToBytes(b64);
    const certificate = readNode(bytes, 0);
    const tbs = children(bytes, certificate)[0];
    let fields = children(bytes, tbs);
    if (fields[0].tag === 0xa0) fields = fields.slice(1); // [0] version
    const [serial, , issuer, validity, subject] = fields;
    let serialBytes = bytes.subarray(serial.start, serial.end);
    while (serialBytes.length > 1 && serialBytes[0] === 0) {
      serialBytes = serialBytes.subarray(1);
    }
    const [notBefore, notAfter] = children(bytes, validity);
    return {
      serialNumber: toHex(serialBytes, ":"),
      issuer: decodeName(bytes, issuer),
      subject: decodeName(bytes, subject),
      notBefore: decodeTime(bytes, notBefore),
      notAfter: decodeTime(bytes, notAfter),
    };
  } catch {
    return undefined;
  }
};

/** SHA-256 fingerprint ("AB:CD:..."), if the browser offers WebCrypto. */
export const sha256Fingerprint = async (
  b64: string
): Promise<string | undefined> => {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return undefined;
  try {
    const bytes = base64ToBytes(b64);
    const digest = await subtle.digest("SHA-256", bytes);
    return toHex(new Uint8Array(digest), ":");
  } catch {
    return undefined;
  }
};
