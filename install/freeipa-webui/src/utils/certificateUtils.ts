/**
 * Helpers of the certificates area (search, details, issue, revoke).
 * Equivalent of the legacy `install/ui/src/freeipa/certificate.js` helpers
 * (CRL reasons, PEM formatting, serial number normalisation, download) plus
 * the URL <-> `cert_find` option mapping of the search page and a minimal
 * DER reader to describe the certificates of a chain.
 */

// ---------------------------------------------------------------------------
// Revocation reasons and status
// ---------------------------------------------------------------------------

/** i18n keys (namespace "certificates", `reasons.*`) of the CRL reasons. */
export type RevocationReasonKey =
  | "unspecified"
  | "keyCompromise"
  | "caCompromise"
  | "affiliationChanged"
  | "superseded"
  | "cessationOfOperation"
  | "certificateHold"
  | "removeFromCrl"
  | "privilegeWithdrawn"
  | "aaCompromise";

/** RFC 5280 CRL reason codes (7 is unused), as in legacy IPA.cert.CRL_REASON. */
export const REVOCATION_REASONS: { code: number; key: RevocationReasonKey }[] =
  [
    { code: 0, key: "unspecified" },
    { code: 1, key: "keyCompromise" },
    { code: 2, key: "caCompromise" },
    { code: 3, key: "affiliationChanged" },
    { code: 4, key: "superseded" },
    { code: 5, key: "cessationOfOperation" },
    { code: 6, key: "certificateHold" },
    { code: 8, key: "removeFromCrl" },
    { code: 9, key: "privilegeWithdrawn" },
    { code: 10, key: "aaCompromise" },
  ];

/** "Certificate hold": the only reason that can be undone (cert_remove_hold). */
export const CERTIFICATE_HOLD = 6;

export const revocationReasonKey = (
  code: number | undefined
): RevocationReasonKey | undefined =>
  REVOCATION_REASONS.find((reason) => reason.code === code)?.key;

/** Values of the `status` option of cert_find (API.txt). */
export const CERT_STATUSES = [
  "VALID",
  "INVALID",
  "REVOKED",
  "EXPIRED",
  "REVOKED_EXPIRED",
] as const;
export type CertStatus = (typeof CERT_STATUSES)[number];

/** i18n key (`status.*`) of a status value. */
export type CertStatusKey =
  | "valid"
  | "invalid"
  | "revoked"
  | "expired"
  | "revokedExpired"
  | "unknown";

export const certStatusKey = (status: string | undefined): CertStatusKey => {
  switch (status) {
    case "VALID":
      return "valid";
    case "INVALID":
      return "invalid";
    case "REVOKED":
      return "revoked";
    case "EXPIRED":
      return "expired";
    case "REVOKED_EXPIRED":
      return "revokedExpired";
    default:
      return "unknown";
  }
};

/** PatternFly label status of a certificate status. */
export const certStatusVariant = (
  status: string | undefined
): "success" | "danger" | "warning" | undefined => {
  switch (status) {
    case "VALID":
      return "success";
    case "REVOKED":
    case "REVOKED_EXPIRED":
      return "danger";
    case "EXPIRED":
    case "INVALID":
      return "warning";
    default:
      return undefined;
  }
};

// ---------------------------------------------------------------------------
// Serial numbers
// ---------------------------------------------------------------------------

/**
 * Hexadecimal ("0x7215..."; prefix optional) to decimal string. Serial
 * numbers are up to 160 bit (random serial numbers): JSON numbers lose
 * precision in JavaScript, so the UI always derives the decimal value from
 * `serial_number_hex` (legacy IPA.cert.normalize_sn). No BigInt: the build
 * targets ES2015.
 */
export const hexToDecimal = (hex: string): string => {
  const digits = hex.trim().replace(/^0x/i, "");
  if (!/^[0-9a-f]+$/i.test(digits)) return "";
  // little-endian base 1e7 limbs
  const limbs: number[] = [0];
  for (const char of digits) {
    let carry = parseInt(char, 16);
    for (let i = 0; i < limbs.length; i++) {
      const value = limbs[i] * 16 + carry;
      limbs[i] = value % 10000000;
      carry = Math.floor(value / 10000000);
    }
    while (carry > 0) {
      limbs.push(carry % 10000000);
      carry = Math.floor(carry / 10000000);
    }
  }
  let result = String(limbs[limbs.length - 1]);
  for (let i = limbs.length - 2; i >= 0; i--) {
    result += String(limbs[i]).padStart(7, "0");
  }
  return result;
};

/** Decimal string of a certificate entry (`serial_number_hex` first). */
export const serialOf = (entry: {
  serial_number?: unknown;
  serial_number_hex?: unknown;
}): string => {
  if (typeof entry.serial_number_hex === "string") {
    const decimal = hexToDecimal(entry.serial_number_hex);
    if (decimal !== "") return decimal;
  }
  if (typeof entry.serial_number === "string") return entry.serial_number;
  if (typeof entry.serial_number === "number") {
    return entry.serial_number.toLocaleString("en-US", {
      useGrouping: false,
      maximumFractionDigits: 0,
    });
  }
  return "";
};

/** Accepted by the SerialNumber parameter: decimal or 0x-prefixed hex. */
export const isValidSerialInput = (value: string): boolean =>
  /^(0x[0-9a-f]+|\d+)$/i.test(value.trim());

/** Numeric order of two decimal strings. */
export const compareDecimal = (a: string, b: string): number => {
  const x = a.replace(/^0+(?=\d)/, "");
  const y = b.replace(/^0+(?=\d)/, "");
  if (x.length !== y.length) return x.length - y.length;
  return x < y ? -1 : x > y ? 1 : 0;
};

// ---------------------------------------------------------------------------
// Dates
// ---------------------------------------------------------------------------

const MONTHS = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
];

/** Parse IPA's certificate dates ("Fri Oct 23 00:49:44 2026 UTC"). */
export const parseIpaDate = (value: string | undefined): Date | undefined => {
  if (!value) return undefined;
  const match =
    /^\w{3} (\w{3}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\d{4}) UTC$/.exec(
      value.trim()
    );
  if (!match) return undefined;
  const month = MONTHS.indexOf(match[1]);
  if (month < 0) return undefined;
  return new Date(
    Date.UTC(
      Number(match[6]),
      month,
      Number(match[2]),
      Number(match[3]),
      Number(match[4]),
      Number(match[5])
    )
  );
};

/** Localised UTC date and time ("23 Oct 2028, 05:47 UTC"). */
export const formatDate = (date: Date | undefined, language: string) => {
  if (!date || isNaN(date.getTime())) return "";
  const text = new Intl.DateTimeFormat(language, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
    timeZone: "UTC",
  }).format(date);
  return `${text} UTC`;
};

/** IPA certificate date formatted for the UI; raw value if unparsable. */
export const formatIpaDate = (value: string | undefined, language: string) => {
  const date = parseIpaDate(value);
  return date ? formatDate(date, language) : (value ?? "");
};

/** "YYYY-MM-DD" (date filter) is a real date. */
export const isValidDateInput = (value: string): boolean => {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!match) return false;
  const date = new Date(
    Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]))
  );
  return (
    date.getUTCFullYear() === Number(match[1]) &&
    date.getUTCMonth() === Number(match[2]) - 1 &&
    date.getUTCDate() === Number(match[3])
  );
};

// ---------------------------------------------------------------------------
// PEM / DER
// ---------------------------------------------------------------------------

const BEGIN_CERT = "-----BEGIN CERTIFICATE-----";
const END_CERT = "-----END CERTIFICATE-----";
const PEM_CERT_REGEXP =
  /-----BEGIN CERTIFICATE-----([^-]*)-----END CERTIFICATE-----/;
const PEM_CSR_REGEXP =
  /-----BEGIN (NEW )?CERTIFICATE REQUEST-----[^-]*-----END (NEW )?CERTIFICATE REQUEST-----/;

/** Base64 in lines of 64 characters (legacy pem_format_base64). */
export const formatBase64Lines = (base64: string): string =>
  (base64.replace(/\s+/g, "").match(/.{1,64}/g) ?? []).join("\n");

/** Base64 DER certificate to PEM (legacy pem_cert_format). */
export const toPem = (certificate: string): string => {
  if (PEM_CERT_REGEXP.test(certificate)) return certificate.trim();
  return `${BEGIN_CERT}\n${formatBase64Lines(certificate)}\n${END_CERT}`;
};

/** Base64 of a PEM or base64 certificate (legacy get_base64). */
export const certificateBase64 = (text: string): string => {
  const match = PEM_CERT_REGEXP.exec(text);
  return (match ? match[1] : text).replace(/\s+/g, "");
};

const isBase64 = (text: string) =>
  text.length > 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(text);

/** The text is a PEM certificate request or bare base64 (DER). */
export const isValidCsrInput = (text: string): boolean => {
  const value = text.trim();
  return PEM_CSR_REGEXP.test(value) || isBase64(value.replace(/\s+/g, ""));
};

/** CSR in PEM format (legacy pem_csr_format): base64 gets the delimiters. */
export const normalizeCsr = (text: string): string => {
  const value = text.trim();
  if (PEM_CSR_REGEXP.test(value)) return value;
  return (
    "-----BEGIN CERTIFICATE REQUEST-----\n" +
    formatBase64Lines(value) +
    "\n-----END CERTIFICATE REQUEST-----"
  );
};

/** The text is a PEM certificate or bare base64 (cert_find `certificate`). */
export const isValidCertificateInput = (text: string): boolean =>
  isBase64(certificateBase64(text));

export const base64ToBytes = (base64: string): Uint8Array => {
  const binary = atob(base64.replace(/\s+/g, ""));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
};

interface Tlv {
  tag: number;
  start: number;
  end: number;
}

const readTlv = (bytes: Uint8Array, offset: number): Tlv => {
  if (offset + 2 > bytes.length) throw new Error("truncated DER");
  const tag = bytes[offset];
  let length = bytes[offset + 1];
  let start = offset + 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4) throw new Error("unsupported DER length");
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + bytes[start + i];
    start += count;
  }
  const end = start + length;
  if (end > bytes.length) throw new Error("truncated DER");
  return { tag, start, end };
};

const childrenOf = (bytes: Uint8Array, parent: Tlv): Tlv[] => {
  const result: Tlv[] = [];
  let offset = parent.start;
  while (offset < parent.end) {
    const child = readTlv(bytes, offset);
    result.push(child);
    offset = child.end;
  }
  return result;
};

const decodeOid = (bytes: Uint8Array, tlv: Tlv): string => {
  const parts: number[] = [];
  let value = 0;
  for (let i = tlv.start; i < tlv.end; i++) {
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

const decodeUtf8 = (bytes: Uint8Array): string => {
  if (typeof TextDecoder !== "undefined") {
    return new TextDecoder("utf-8").decode(bytes);
  }
  let text = "";
  bytes.forEach((byte) => (text += String.fromCharCode(byte)));
  return text;
};

const decodeString = (bytes: Uint8Array, tlv: Tlv): string => {
  const content = bytes.subarray(tlv.start, tlv.end);
  switch (tlv.tag) {
    case 0x0c: // UTF8String
      return decodeUtf8(content);
    case 0x1e: {
      // BMPString (UTF-16BE)
      let text = "";
      for (let i = 0; i + 1 < content.length; i += 2) {
        text += String.fromCharCode(content[i] * 256 + content[i + 1]);
      }
      return text;
    }
    default: {
      // PrintableString, IA5String, T61String, ...
      let text = "";
      content.forEach((byte) => (text += String.fromCharCode(byte)));
      return text;
    }
  }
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
  "1.2.840.113549.1.9.1": "E",
  "0.9.2342.19200300.100.1.1": "UID",
  "0.9.2342.19200300.100.1.25": "DC",
};

const escapeDnValue = (value: string) =>
  value.replace(/([,+"\\<>;=])/g, "\\$1").replace(/^([ #])|( )$/g, "\\$1$2");

/** X.501 Name to an RFC 4514 string (most specific RDN first, like IPA). */
const decodeName = (bytes: Uint8Array, name: Tlv): string =>
  childrenOf(bytes, name)
    .map((rdn) =>
      childrenOf(bytes, rdn)
        .map((attribute) => {
          const [type, value] = childrenOf(bytes, attribute);
          const oid = decodeOid(bytes, type);
          return `${ATTRIBUTE_NAMES[oid] ?? oid}=${escapeDnValue(
            decodeString(bytes, value)
          )}`;
        })
        .join("+")
    )
    .reverse()
    .join(",");

const decodeTime = (bytes: Uint8Array, tlv: Tlv): Date | undefined => {
  const text = decodeString(bytes, tlv);
  const match =
    tlv.tag === 0x17
      ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(text)
      : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z$/.exec(text);
  if (!match) return undefined;
  let year = Number(match[1]);
  if (tlv.tag === 0x17) year += year < 50 ? 2000 : 1900;
  return new Date(
    Date.UTC(
      year,
      Number(match[2]) - 1,
      Number(match[3]),
      Number(match[4]),
      Number(match[5]),
      Number(match[6] ?? 0)
    )
  );
};

export interface CertificateSummary {
  subject: string;
  issuer: string;
  serialNumberHex: string;
  notBefore?: Date;
  notAfter?: Date;
}

/**
 * Subject, issuer, serial number and validity of a base64 DER certificate
 * (used for the chain, which cert_show returns as bare DER). Undefined if
 * the data cannot be read.
 */
export const parseCertificateSummary = (
  base64: string
): CertificateSummary | undefined => {
  try {
    const bytes = base64ToBytes(base64);
    const certificate = readTlv(bytes, 0);
    const [tbs] = childrenOf(bytes, certificate);
    const fields = childrenOf(bytes, tbs);
    // optional [0] EXPLICIT version
    const offset = fields[0].tag === 0xa0 ? 1 : 0;
    const serial = fields[offset];
    const issuer = fields[offset + 2];
    const validity = childrenOf(bytes, fields[offset + 3]);
    const subject = fields[offset + 4];
    let hex = "";
    for (let i = serial.start; i < serial.end; i++) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    hex = hex.replace(/^0+(?=.)/, "").toUpperCase();
    return {
      subject: decodeName(bytes, subject),
      issuer: decodeName(bytes, issuer),
      serialNumberHex: "0x" + hex,
      notBefore: decodeTime(bytes, validity[0]),
      notAfter: decodeTime(bytes, validity[1]),
    };
  } catch {
    return undefined;
  }
};

/** Value of the first CN of a DN string (for titles). */
export const commonNameOf = (dn: string | undefined): string => {
  const match = /(?:^|,)\s*CN=((?:\\.|[^,])*)/i.exec(dn ?? "");
  return match ? match[1].replace(/\\(.)/g, "$1") : "";
};

/** URL of the details page of a certificate (legacy navigation with cacn). */
export const certificateUrl = (serialNumber: string, cacn?: string) =>
  `/certificates/${encodeURIComponent(serialNumber)}` +
  (cacn ? `?cacn=${encodeURIComponent(cacn)}` : "");

// ---------------------------------------------------------------------------
// Download
// ---------------------------------------------------------------------------

/** Let the browser save `data` as file `filename` (legacy perform_download). */
export const downloadFile = (
  filename: string,
  data: BlobPart,
  mimeType: string
) => {
  const blob = new Blob([data], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.style.display = "none";
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 0);
};

// ---------------------------------------------------------------------------
// Search filters (URL search params <-> cert_find options)
// ---------------------------------------------------------------------------

/** Date range options of cert_find. */
export const DATE_OPTIONS = [
  "validnotbefore_from",
  "validnotbefore_to",
  "validnotafter_from",
  "validnotafter_to",
  "issuedon_from",
  "issuedon_to",
  "revokedon_from",
  "revokedon_to",
] as const;
export type DateOption = (typeof DATE_OPTIONS)[number];

/** Multi-valued owner options of cert_find. */
export const OWNER_OPTIONS = [
  "user",
  "no_user",
  "host",
  "no_host",
  "service",
  "no_service",
] as const;
export type OwnerOption = (typeof OWNER_OPTIONS)[number];

/** Single-valued text options of cert_find. */
export const TEXT_OPTIONS = [
  "subject",
  "issuer",
  "cacn",
  "status",
  "revocation_reason",
  "min_serial_number",
  "max_serial_number",
  ...DATE_OPTIONS,
  "certificate",
  "sizelimit",
  "timelimit",
] as const;
export type TextOption = (typeof TEXT_OPTIONS)[number];

export type CertSearchFilters = Record<TextOption, string> &
  Record<OwnerOption, string[]> & { exactly: boolean };

/** Every option a filter can be: the URL search param has the same name. */
export type FilterOption = TextOption | OwnerOption | "exactly";

export const emptyFilters = (): CertSearchFilters => {
  const filters = { exactly: false } as CertSearchFilters;
  for (const option of TEXT_OPTIONS) filters[option] = "";
  for (const option of OWNER_OPTIONS) filters[option] = [];
  return filters;
};

/** Filters of the search page from its URL search params. */
export const filtersFromParams = (
  params: URLSearchParams
): CertSearchFilters => {
  const filters = emptyFilters();
  for (const option of TEXT_OPTIONS) {
    filters[option] = (params.get(option) ?? "").trim();
  }
  for (const option of OWNER_OPTIONS) {
    filters[option] = params
      .getAll(option)
      .map((value) => value.trim())
      .filter((value) => value !== "");
  }
  filters.exactly = params.get("exactly") === "true";
  return filters;
};

/**
 * Write `filters` into a copy of `params` (other params such as the page
 * size are kept, the page number is reset).
 */
export const filtersToParams = (
  filters: CertSearchFilters,
  params: URLSearchParams
): URLSearchParams => {
  const next = new URLSearchParams(params);
  next.delete("p");
  for (const option of TEXT_OPTIONS) {
    const value = filters[option].trim();
    if (value !== "") {
      next.set(option, value);
    } else {
      next.delete(option);
    }
  }
  for (const option of OWNER_OPTIONS) {
    next.delete(option);
    filters[option].forEach((value) => next.append(option, value));
  }
  if (filters.exactly) {
    next.set("exactly", "true");
  } else {
    next.delete("exactly");
  }
  return next;
};

/** "a, b  c" -> ["a", "b", "c"] (owner filters). */
export const splitList = (text: string): string[] =>
  text
    .split(/[\s,]+/)
    .map((value) => value.trim())
    .filter((value) => value !== "");

/**
 * Options of cert_find for the filters. Without an explicit size limit the
 * configured search size limit of IPA applies (like the legacy search
 * facet): the certificate database of a CA can be very large; truncated
 * results show the size limit warning and the size limit filter allows more
 * (0 = unlimited).
 */
export const buildCertFindOptions = (
  filters: CertSearchFilters,
  defaultSizeLimit: number
): Record<string, string | number | boolean | string[]> => {
  const options: Record<string, string | number | boolean | string[]> = {};
  const text = (option: TextOption) => filters[option].trim();

  for (const option of [
    "subject",
    "issuer",
    "cacn",
    "status",
  ] as TextOption[]) {
    if (text(option) !== "") options[option] = text(option);
  }
  if (filters.exactly && text("subject") !== "") options.exactly = true;
  if (/^\d+$/.test(text("revocation_reason"))) {
    options.revocation_reason = Number(text("revocation_reason"));
  }
  for (const option of [
    "min_serial_number",
    "max_serial_number",
  ] as TextOption[]) {
    if (isValidSerialInput(text(option))) options[option] = text(option);
  }
  for (const option of DATE_OPTIONS) {
    // ISO 8601 date, accepted by the DateTime parameter ("%Y-%m-%dZ")
    if (isValidDateInput(text(option))) options[option] = `${text(option)}Z`;
  }
  for (const option of OWNER_OPTIONS) {
    if (filters[option].length > 0) options[option] = [...filters[option]];
  }
  if (text("certificate") !== "") {
    options.certificate = certificateBase64(text("certificate"));
  }
  options.sizelimit = /^\d+$/.test(text("sizelimit"))
    ? Number(text("sizelimit"))
    : defaultSizeLimit;
  if (/^\d+$/.test(text("timelimit"))) {
    options.timelimit = Number(text("timelimit"));
  }
  return options;
};

/** Filters that differ from the empty search, in display order. */
export const activeFilterOptions = (
  filters: CertSearchFilters
): FilterOption[] => {
  const active: FilterOption[] = [];
  for (const option of TEXT_OPTIONS) {
    if (filters[option] !== "") active.push(option);
    if (option === "subject" && filters.exactly) active.push("exactly");
  }
  for (const option of OWNER_OPTIONS) {
    if (filters[option].length > 0) active.push(option);
  }
  return active;
};

/** Copy of `filters` without `option`. */
export const withoutFilter = (
  filters: CertSearchFilters,
  option: FilterOption
): CertSearchFilters => {
  const next: CertSearchFilters = {
    ...filters,
    ...OWNER_OPTIONS.reduce(
      (acc, key) => ({ ...acc, [key]: [...filters[key]] }),
      {} as Record<OwnerOption, string[]>
    ),
  };
  if (option === "exactly") {
    next.exactly = false;
  } else if ((OWNER_OPTIONS as readonly string[]).includes(option)) {
    next[option as OwnerOption] = [];
  } else {
    next[option as TextOption] = "";
    if (option === "subject") next.exactly = false;
  }
  return next;
};

/** Validation of the free-text filters (undefined = valid). */
export const filterErrors = (
  filters: CertSearchFilters
): Partial<
  Record<FilterOption, "serial" | "date" | "number" | "certificate">
> => {
  const errors: Partial<
    Record<FilterOption, "serial" | "date" | "number" | "certificate">
  > = {};
  for (const option of [
    "min_serial_number",
    "max_serial_number",
  ] as TextOption[]) {
    if (filters[option] !== "" && !isValidSerialInput(filters[option])) {
      errors[option] = "serial";
    }
  }
  for (const option of DATE_OPTIONS) {
    if (filters[option] !== "" && !isValidDateInput(filters[option])) {
      errors[option] = "date";
    }
  }
  for (const option of ["sizelimit", "timelimit"] as TextOption[]) {
    if (filters[option] !== "" && !/^\d+$/.test(filters[option].trim())) {
      errors[option] = "number";
    }
  }
  if (
    filters.certificate !== "" &&
    !isValidCertificateInput(filters.certificate)
  ) {
    errors.certificate = "certificate";
  }
  return errors;
};
