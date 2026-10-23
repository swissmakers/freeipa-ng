/**
 * Certificate authorities and certificate profiles ("cas-profiles" area).
 *
 * API commands (see API.txt):
 * - ca_find, ca_show (--all --rights: certificate + chain), ca_add, ca_mod
 *   (description, rename), ca_del, ca_enable, ca_disable
 * - certprofile_find, certprofile_show (--out: raw configuration),
 *   certprofile_import, certprofile_mod (description, store flag, file),
 *   certprofile_del
 *
 * JSON-RPC errors are returned as RTK Query errors (`rejectRpcErrors`), the
 * batch mutations report the outcome of every object.
 */
import { api, Command, getBatchCommand, getCommand, ipaObjectTag } from "./rpc";
import { getRpcError, IpaRpcError } from "./rpcErrors";
import { i18n } from "src/i18n";
import {
  apiToCertificateAuthority,
  apiToCertProfile,
  CertificateAuthority,
  CertProfile,
  profileConfigText,
} from "src/utils/casProfilesUtils";

interface RpcEnvelope<T> {
  result: T;
}

type FindResult = RpcEnvelope<{
  result: Record<string, unknown>[];
  count: number;
  truncated?: boolean;
}>;

type ShowResult = RpcEnvelope<{
  result: Record<string, unknown>;
  value: string;
  messages?: { message?: string; name?: string }[];
}>;

type BatchResult = RpcEnvelope<{
  results: Record<string, unknown>[];
}>;

interface CaFindData {
  entries: CertificateAuthority[];
  truncated: boolean;
}

interface CaShowData {
  ca: CertificateAuthority;
  /** Server messages, e.g. "certificate not available yet" for a new CA. */
  messages: string[];
}

interface CertProfileFindData {
  entries: CertProfile[];
  truncated: boolean;
}

/** Outcome of a batch operation on several objects. */
export interface BatchOutcome {
  succeeded: string[];
  failed: { name: string; error: IpaRpcError }[];
}

interface CaAddPayload {
  cn: string;
  ipacasubjectdn: string;
  description?: string;
}

interface CaModPayload {
  cn: string;
  description?: string;
  rename?: string;
}

interface CaDeletePayload {
  names: string[];
  /** Disable each CA first (ca_del refuses enabled CAs). */
  disableFirst: boolean;
}

interface CertProfileImportPayload {
  cn: string;
  description: string;
  file: string;
  ipacertprofilestoreissued: boolean;
}

interface CertProfileModPayload {
  cn: string;
  description?: string;
  ipacertprofilestoreissued?: boolean;
  /** New raw profile configuration. */
  file?: string;
}

// Tags: own objects, the upstream selectors of the issue/revoke dialogs
// (rpcCerts.ts) and CA ACLs, whose members change on delete/rename.
const CA_TAGS = [
  ipaObjectTag("ca"),
  "CertificateAuthority" as const,
  ipaObjectTag("caacl"),
];
const PROFILE_TAGS = [
  ipaObjectTag("certprofile"),
  "CertProfile" as const,
  ipaObjectTag("caacl"),
];

/** Results of a batch, grouped by object (several commands per object). */
const batchOutcome = (
  response: BatchResult,
  names: string[],
  commandsPerName = 1
): BatchOutcome => {
  const results = response.result?.results ?? [];
  const outcome: BatchOutcome = { succeeded: [], failed: [] };
  names.forEach((name, idx) => {
    const items = results.slice(
      idx * commandsPerName,
      (idx + 1) * commandsPerName
    );
    const errors = items
      .map((item) => getRpcError(item))
      .filter((e): e is IpaRpcError => e !== undefined);
    const last = items[items.length - 1];
    if (last && getRpcError(last) === undefined) {
      outcome.succeeded.push(name);
    } else {
      outcome.failed.push({
        name,
        // a missing result (should not happen) still names the object
        error: errors[0] ?? {
          code: 0,
          name: "",
          message: i18n.t("common:messages.unknownError"),
        },
      });
    }
  });
  return outcome;
};

const messagesOf = (response: ShowResult): string[] =>
  (response.result?.messages ?? [])
    .filter((m) => m.name !== "VersionMissing" && m.message)
    .map((m) => m.message as string);

const casProfilesApi = api.injectEndpoints({
  endpoints: (build) => ({
    // ---------------------------------------------------------------------
    // Certificate authorities
    caFind: build.query<CaFindData, string>({
      query: (searchValue) =>
        getCommand({
          method: "ca_find",
          // all primary keys, paginated client side (no --all: that would
          // fetch every CA certificate from the CA)
          params: [[searchValue], { sizelimit: 0 }],
        }),
      transformResponse: (response: FindResult): CaFindData => ({
        entries: (response.result?.result ?? []).map(apiToCertificateAuthority),
        truncated: response.result?.truncated ?? false,
      }),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [ipaObjectTag("ca")],
    }),
    caShow: build.query<CaShowData, string>({
      query: (cn) =>
        getCommand({
          method: "ca_show",
          // --all includes the certificate and the chain
          params: [[cn], { all: true, rights: true }],
        }),
      transformResponse: (response: ShowResult): CaShowData => ({
        ca: apiToCertificateAuthority(response.result.result),
        messages: messagesOf(response),
      }),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [ipaObjectTag("ca")],
    }),
    caAdd: build.mutation<CertificateAuthority, CaAddPayload>({
      query: ({ cn, ipacasubjectdn, description }) => {
        const options: Record<string, unknown> = { ipacasubjectdn };
        if (description) options.description = description;
        return getCommand({ method: "ca_add", params: [[cn], options] });
      },
      transformResponse: (response: ShowResult) =>
        apiToCertificateAuthority(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: CA_TAGS,
    }),
    caMod: build.mutation<CertificateAuthority, CaModPayload>({
      query: ({ cn, description, rename }) => {
        const options: Record<string, unknown> = {};
        if (description !== undefined) options.description = description;
        if (rename !== undefined) options.rename = rename;
        return getCommand({ method: "ca_mod", params: [[cn], options] });
      },
      transformResponse: (response: ShowResult) =>
        apiToCertificateAuthority(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: CA_TAGS,
    }),
    caDelete: build.mutation<BatchOutcome, CaDeletePayload>({
      query: ({ names, disableFirst }) =>
        getBatchCommand(
          names.flatMap((cn): Command[] => [
            ...(disableFirst
              ? [{ method: "ca_disable", params: [[cn], {}] }]
              : []),
            { method: "ca_del", params: [[cn], {}] },
          ])
        ),
      transformResponse: (
        response: BatchResult,
        _meta,
        { names, disableFirst }
      ) => batchOutcome(response, names, disableFirst ? 2 : 1),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: CA_TAGS,
    }),
    caSetEnabled: build.mutation<
      BatchOutcome,
      { names: string[]; enable: boolean }
    >({
      query: ({ names, enable }) =>
        getBatchCommand(
          names.map(
            (cn): Command => ({
              method: enable ? "ca_enable" : "ca_disable",
              params: [[cn], {}],
            })
          )
        ),
      transformResponse: (response: BatchResult, _meta, { names }) =>
        batchOutcome(response, names),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [ipaObjectTag("ca")],
    }),

    // ---------------------------------------------------------------------
    // Certificate profiles
    certprofileFind: build.query<CertProfileFindData, string>({
      query: (searchValue) =>
        getCommand({
          method: "certprofile_find",
          params: [[searchValue], { sizelimit: 0 }],
        }),
      transformResponse: (response: FindResult): CertProfileFindData => ({
        entries: (response.result?.result ?? []).map(apiToCertProfile),
        truncated: response.result?.truncated ?? false,
      }),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [ipaObjectTag("certprofile")],
    }),
    certprofileShow: build.query<CertProfile, string>({
      query: (cn) =>
        getCommand({
          method: "certprofile_show",
          params: [[cn], { all: true, rights: true }],
        }),
      transformResponse: (response: ShowResult) =>
        apiToCertProfile(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [ipaObjectTag("certprofile")],
    }),
    /** Raw profile configuration (`certprofile_show --out`), as text. */
    certprofileConfig: build.query<string, string>({
      query: (cn) =>
        getCommand({
          method: "certprofile_show",
          // the server returns the configuration when `out` is present;
          // writing it to a file is done by the CLI only
          params: [[cn], { out: `${cn}.cfg` }],
        }),
      transformResponse: (response: ShowResult) =>
        profileConfigText(response.result.result.config),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [ipaObjectTag("certprofile")],
    }),
    certprofileImport: build.mutation<CertProfile, CertProfileImportPayload>({
      query: ({ cn, description, file, ipacertprofilestoreissued }) =>
        getCommand({
          method: "certprofile_import",
          params: [[cn], { description, file, ipacertprofilestoreissued }],
        }),
      transformResponse: (response: ShowResult) =>
        apiToCertProfile(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: PROFILE_TAGS,
    }),
    certprofileMod: build.mutation<CertProfile, CertProfileModPayload>({
      query: ({ cn, description, ipacertprofilestoreissued, file }) => {
        const options: Record<string, unknown> = {};
        if (description !== undefined) options.description = description;
        if (ipacertprofilestoreissued !== undefined) {
          options.ipacertprofilestoreissued = ipacertprofilestoreissued;
        }
        if (file !== undefined) options.file = file;
        return getCommand({
          method: "certprofile_mod",
          params: [[cn], options],
        });
      },
      transformResponse: (response: ShowResult) =>
        apiToCertProfile(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: PROFILE_TAGS,
    }),
    certprofileDelete: build.mutation<BatchOutcome, string[]>({
      query: (names) =>
        getBatchCommand(
          names.map(
            (cn): Command => ({ method: "certprofile_del", params: [[cn], {}] })
          )
        ),
      transformResponse: (response: BatchResult, _meta, names) =>
        batchOutcome(response, names),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: PROFILE_TAGS,
    }),
  }),
  overrideExisting: false,
});

export const {
  useCaFindQuery,
  useCaShowQuery,
  useCaAddMutation,
  useCaModMutation,
  useCaDeleteMutation,
  useCaSetEnabledMutation,
  useCertprofileFindQuery,
  useCertprofileShowQuery,
  useCertprofileConfigQuery,
  useCertprofileImportMutation,
  useCertprofileModMutation,
  useCertprofileDeleteMutation,
} = casProfilesApi;
