/**
 * Endpoints of the certificates area (legacy certificate.js: search, details,
 * revoke, remove hold, generic issue) plus `cert_status` and the CA /
 * profile lists of its dialogs. Request shapes: API.txt (cert_find,
 * cert_show, cert_revoke, cert_remove_hold, cert_request, cert_status,
 * ca_find, certprofile_find).
 *
 * Serial numbers are passed as decimal strings (or "0x" hex as typed by the
 * user): JSON numbers above 2^53 lose precision in JavaScript, so results
 * are normalised from `serial_number_hex` (see certificateUtils.serialOf).
 */
import { api, FindRPCResponse, getCommand, ipaObjectTag } from "./rpc";
import { serialOf } from "src/utils/certificateUtils";

type RawEntry = Record<string, unknown>;

/**
 * Plain value of an IPA JSON value. With an API version in the request, IPA
 * encodes special types as objects: {"__base64__": ...} (binary),
 * {"__dns_name__": ...} (DNS names, e.g. san_dnsname) and
 * {"__datetime__": ...}.
 */
const scalar = (value: unknown): string | undefined => {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const special = Object.entries(value).find(([key]) =>
      /^__\w+__$/.test(key)
    );
    if (special && typeof special[1] === "string") return special[1];
  }
  return undefined;
};

const str = (value: unknown): string | undefined =>
  scalar(Array.isArray(value) ? value[0] : value);

const strList = (value: unknown): string[] =>
  (Array.isArray(value) ? value : [value])
    .map(scalar)
    .filter((item): item is string => item !== undefined && item !== "");

/** One row of the certificate search (cert_find). */
export interface CertificateEntry {
  /** Decimal serial number (exact, derived from the hex value). */
  serialNumber: string;
  serialNumberHex: string;
  subject: string;
  issuer: string;
  /** Issuing CA; missing for certificates not issued by the IPA CA. */
  cacn?: string;
  /** VALID, REVOKED, ...; missing for certificates only found in LDAP. */
  status?: string;
  revoked?: boolean;
  revocationReason?: number;
  validNotBefore?: string;
  validNotAfter?: string;
}

/** Subject alternative name attributes of cert_show (`san_*`). */
const SAN_ATTRIBUTES = [
  "san_dnsname",
  "san_rfc822name",
  "san_uri",
  "san_ipaddress",
  "san_directoryname",
  "san_other_upn",
  "san_other_kpn",
  "san_x400address",
  "san_edipartyname",
  "san_other",
] as const;
export type SanAttribute = (typeof SAN_ATTRIBUTES)[number];

/** cert_show --all --chain */
export interface CertificateDetails extends CertificateEntry {
  /** Base64 DER. */
  certificate: string;
  sha1Fingerprint?: string;
  sha256Fingerprint?: string;
  /** Base64 DER of the certificate and its issuers (cert first). */
  chain: string[];
  san: Partial<Record<SanAttribute, string[]>>;
  owners: { user: string[]; host: string[]; service: string[] };
}

const toEntry = (raw: RawEntry): CertificateEntry => {
  const reason = raw.revocation_reason;
  return {
    serialNumber: serialOf(raw),
    serialNumberHex: str(raw.serial_number_hex) ?? "",
    subject: str(raw.subject) ?? "",
    issuer: str(raw.issuer) ?? "",
    cacn: str(raw.cacn),
    status: str(raw.status),
    revoked: typeof raw.revoked === "boolean" ? raw.revoked : undefined,
    revocationReason:
      typeof reason === "number"
        ? reason
        : typeof reason === "string" && /^\d+$/.test(reason)
          ? Number(reason)
          : undefined,
    validNotBefore: str(raw.valid_not_before),
    validNotAfter: str(raw.valid_not_after),
  };
};

const toDetails = (raw: RawEntry): CertificateDetails => {
  const san: Partial<Record<SanAttribute, string[]>> = {};
  for (const attribute of SAN_ATTRIBUTES) {
    const values = strList(raw[attribute]);
    if (values.length > 0) san[attribute] = values;
  }
  const certificate =
    str(raw.certificate) ??
    strList(raw.usercertificate)[0] ??
    strList(raw.certificate)[0] ??
    "";
  return {
    ...toEntry(raw),
    certificate,
    sha1Fingerprint: str(raw.sha1_fingerprint),
    sha256Fingerprint: str(raw.sha256_fingerprint),
    chain: strList(raw.certificate_chain),
    san,
    owners: {
      user: strList(raw.owner_user),
      host: strList(raw.owner_host),
      service: strList(raw.owner_service),
    },
  };
};

export type CertificateView =
  | "valid"
  | "expiring"
  | "expired"
  | "revoked"
  | "all";
interface InventoryResult {
  certificates: CertificateEntry[];
  count: number;
  counts: Partial<Record<CertificateView, number>>;
  truncated: boolean;
}

interface CertFindResult {
  certificates: CertificateEntry[];
  truncated: boolean;
}

/** Arguments of a single-certificate command. */
interface SerialArgs {
  serialNumber: string;
  cacn?: string;
}

interface CertRevokeArgs extends SerialArgs {
  revocationReason: number;
}

interface CertRequestArgs {
  csr: string;
  principal: string;
  add: boolean;
  cacn: string;
  /** Empty: the server's default profile. */
  profileId: string;
}

/** Result of cert_request (and of cert_status). */
export interface CertRequestResult {
  requestId?: string;
  requestStatus?: string;
  serialNumber?: string;
  subject?: string;
  cacn?: string;
}

interface CertStatusArgs {
  requestId: string;
  cacn: string;
}

interface CaListEntry {
  cn: string;
  description?: string;
  subjectDn?: string;
}

interface ProfileListEntry {
  cn: string;
  description?: string;
}

const resultEntry = (response: FindRPCResponse): RawEntry =>
  (response.result?.result ?? {}) as RawEntry;

const toRequestResult = (raw: RawEntry): CertRequestResult => ({
  requestId: str(raw.request_id),
  requestStatus: str(raw.cert_request_status),
  serialNumber:
    raw.serial_number !== undefined || raw.serial_number_hex !== undefined
      ? serialOf(raw)
      : undefined,
  subject: str(raw.subject),
  cacn: str(raw.cacn),
});

/** Objects whose pages show certificates (legacy cert_update_policy). */
const CERT_OWNER_TAGS = [
  ipaObjectTag("cert"),
  ipaObjectTag("user"),
  ipaObjectTag("host"),
  ipaObjectTag("service"),
];

const certificatesApi = api.injectEndpoints({
  endpoints: (build) => ({
    certInventory: build.query<
      InventoryResult,
      {
        view: CertificateView;
        offset: number;
        limit: number;
        sort: string;
        descending: boolean;
        subject?: string;
        cacn?: string;
      }
    >({
      query: (options) =>
        getCommand({ method: "cert_inventory", params: [[], options] }),
      extraOptions: { rejectRpcErrors: true, suppressTruncationWarning: true },
      transformResponse: (response: FindRPCResponse) => {
        const { result, count, truncated, counts } =
          response.result as FindRPCResponse["result"] & {
            counts: InventoryResult["counts"];
          };
        return {
          certificates: Array.isArray(result) ? result.map(toEntry) : [],
          count,
          counts: counts ?? {},
          truncated,
        };
      },
      providesTags: [ipaObjectTag("cert")],
    }),
    certFind: build.query<
      CertFindResult,
      Record<string, string | number | boolean | string[]>
    >({
      query: (options) =>
        getCommand({ method: "cert_find", params: [[], options] }),
      extraOptions: { rejectRpcErrors: true, suppressTruncationWarning: true },
      transformResponse: (response: FindRPCResponse): CertFindResult => {
        const result = response.result?.result as unknown;
        return {
          certificates: Array.isArray(result)
            ? (result as RawEntry[]).map(toEntry)
            : [],
          truncated: response.result?.truncated === true,
        };
      },
      providesTags: [ipaObjectTag("cert")],
    }),
    certShow: build.query<CertificateDetails, SerialArgs>({
      query: ({ serialNumber, cacn }) =>
        getCommand({
          method: "cert_show",
          params: [
            [serialNumber],
            { all: true, chain: true, ...(cacn ? { cacn } : {}) },
          ],
        }),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (response: FindRPCResponse) =>
        toDetails(resultEntry(response)),
      providesTags: [ipaObjectTag("cert")],
    }),
    certRevoke: build.mutation<unknown, CertRevokeArgs>({
      query: ({ serialNumber, cacn, revocationReason }) =>
        getCommand({
          method: "cert_revoke",
          params: [
            [serialNumber],
            {
              revocation_reason: revocationReason,
              ...(cacn ? { cacn } : {}),
            },
          ],
        }),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: CERT_OWNER_TAGS,
    }),
    certRemoveHold: build.mutation<unknown, SerialArgs>({
      query: ({ serialNumber, cacn }) =>
        getCommand({
          method: "cert_remove_hold",
          params: [[serialNumber], cacn ? { cacn } : {}],
        }),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: CERT_OWNER_TAGS,
    }),
    certRequest: build.mutation<CertRequestResult, CertRequestArgs>({
      query: ({ csr, principal, add, cacn, profileId }) =>
        getCommand({
          method: "cert_request",
          params: [
            [csr],
            {
              principal,
              cacn,
              ...(add ? { add: true } : {}),
              ...(profileId ? { profile_id: profileId } : {}),
            },
          ],
        }),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (response: FindRPCResponse) =>
        toRequestResult(resultEntry(response)),
      invalidatesTags: CERT_OWNER_TAGS,
    }),
    certStatus: build.mutation<CertRequestResult, CertStatusArgs>({
      query: ({ requestId, cacn }) =>
        getCommand({
          method: "cert_status",
          params: [[requestId], { cacn }],
        }),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (response: FindRPCResponse) =>
        toRequestResult(resultEntry(response)),
    }),
    certificatesCaList: build.query<CaListEntry[], { sizeLimit: number }>({
      query: ({ sizeLimit }) =>
        getCommand({
          method: "ca_find",
          params: [[], { sizelimit: sizeLimit }],
        }),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (response: FindRPCResponse) => {
        const result = response.result?.result as unknown;
        return (Array.isArray(result) ? (result as RawEntry[]) : [])
          .map((raw) => ({
            cn: str(raw.cn) ?? "",
            description: str(raw.description),
            subjectDn: str(raw.ipacasubjectdn),
          }))
          .filter((ca) => ca.cn !== "");
      },
      providesTags: [ipaObjectTag("ca")],
    }),
    certificatesProfileList: build.query<
      ProfileListEntry[],
      { sizeLimit: number }
    >({
      query: ({ sizeLimit }) =>
        getCommand({
          method: "certprofile_find",
          params: [[], { sizelimit: sizeLimit }],
        }),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (response: FindRPCResponse) => {
        const result = response.result?.result as unknown;
        return (Array.isArray(result) ? (result as RawEntry[]) : [])
          .map((raw) => ({
            cn: str(raw.cn) ?? "",
            description: str(raw.description),
          }))
          .filter((profile) => profile.cn !== "");
      },
      providesTags: [ipaObjectTag("certprofile")],
    }),
  }),
  overrideExisting: false,
});

export const {
  useCertFindQuery,
  useCertInventoryQuery,
  useCertShowQuery,
  useCertRevokeMutation,
  useCertRemoveHoldMutation,
  useCertRequestMutation,
  useCertStatusMutation,
  useCertificatesCaListQuery,
  useCertificatesProfileListQuery,
} = certificatesApi;
