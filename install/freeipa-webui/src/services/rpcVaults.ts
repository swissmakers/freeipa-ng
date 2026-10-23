/**
 * Vault endpoints (legacy vault.js; API.txt: vault_*, vaultcontainer_*,
 * vaultconfig_show, kra_is_enabled).
 *
 * - Lists use `sizelimit: 0` (all vaults, paginated in the browser).
 * - JSON-RPC errors are rejected (`rejectRpcErrors`), use describeError().
 * - Bytes parameters are passed as base64 strings in the arguments (the
 *   Redux store only holds serializable data) and sent as {__base64__}.
 * - vault_archive_internal / vault_retrieve_internal carry only data that
 *   is encrypted with a single-use session key (see utils/vaultCrypto.ts);
 *   passwords, private keys and plaintext never reach these endpoints.
 */
import {
  api,
  BatchRPCResponse,
  Command,
  FindRPCResponse,
  getBatchCommand,
  getCommand,
  ipaObjectTag,
} from "./rpc";
import {
  apiToVault,
  apiToVaultContainer,
  bytesValueToBase64,
  containerOptions,
  MemberKind,
  memberOption,
  MemberRelation,
  Vault,
  VaultContainer,
  VaultContainerEntry,
  VaultScope,
  VaultType,
} from "src/utils/vaultUtils";
import { base64Encode, utf8Encode } from "src/utils/vaultCrypto";

const VAULT_TAG = ipaObjectTag("vault");
const CONTAINER_TAG = ipaObjectTag("vaultcontainer");
const CONFIG_TAG = ipaObjectTag("vaultconfig");

const b64 = (value: string) => ({ __base64__: value });

const scopeOptions = (scope: VaultScope): Record<string, boolean> => {
  switch (scope) {
    case "user":
      return { users: true };
    case "service":
      return { services: true };
    case "shared":
      return { shared: true };
    default:
      return {};
  }
};

interface ShowResponse {
  result: { result: Record<string, unknown> };
}

/** Result of vault(container)_add/remove_member/owner. */
export interface VaultMemberModResult {
  completed: number;
  /** Failed names with reason, flattened over member kinds. */
  failed: { name: string; reason: string }[];
}

interface VaultConfig {
  /** DER transport certificate, base64. */
  transportCert: string;
  kraServers: string[];
  wrappingDefaultAlgorithm?: string;
  wrappingSupportedAlgorithms?: string[];
}

export interface VaultRef {
  cn: string;
  container: VaultContainer;
}

interface VaultAddPayload extends VaultRef {
  description?: string;
  ipavaulttype: VaultType;
  /** base64 */
  ipavaultsalt?: string;
  /** PEM text */
  ipavaultpublickey?: string;
}

interface VaultModPayload extends VaultRef {
  description?: string;
  /** base64 */
  ipavaultsalt?: string;
  /** PEM text */
  ipavaultpublickey?: string;
}

interface VaultArchivePayload extends VaultRef {
  /** base64 of the wrapped session key */
  sessionKey: string;
  /** base64 of the encrypted payload */
  vaultData: string;
  /** base64 of the AES-CBC IV */
  nonce: string;
  wrappingAlgo: string;
}

interface VaultRetrievePayload extends VaultRef {
  sessionKey: string;
  wrappingAlgo: string;
}

interface VaultRetrieveResult {
  /** base64 */
  vaultData: string;
  /** base64 */
  nonce: string;
}

const flattenFailed = (failed: unknown): { name: string; reason: string }[] => {
  const out: { name: string; reason: string }[] = [];
  const walk = (value: unknown) => {
    if (Array.isArray(value)) {
      if (
        value.length === 2 &&
        typeof value[0] === "string" &&
        typeof value[1] === "string"
      ) {
        out.push({ name: value[0], reason: value[1] });
      } else {
        value.forEach(walk);
      }
    } else if (value && typeof value === "object") {
      Object.values(value).forEach(walk);
    }
  };
  walk(failed);
  return out;
};

const toMemberModResult = (response: {
  result: { completed?: number; failed?: unknown };
}): VaultMemberModResult => ({
  completed: Number(response.result?.completed ?? 0),
  failed: flattenFailed(response.result?.failed),
});

const vaultsApi = api.injectEndpoints({
  endpoints: (build) => ({
    /**
     * vault_find of a search page, or of one container (all entries,
     * paginated client side).
     */
    vaultFind: build.query<
      Vault[],
      { scope: VaultScope; criteria: string; container?: VaultContainer }
    >({
      query: ({ scope, criteria, container }) =>
        getCommand({
          method: "vault_find",
          params: [
            [criteria],
            {
              ...(container
                ? containerOptions(container)
                : scopeOptions(scope)),
              sizelimit: 0,
            },
          ],
        }),
      transformResponse: (response: FindRPCResponse) =>
        (response.result.result as unknown as Record<string, unknown>[]).map(
          apiToVault
        ),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [VAULT_TAG],
    }),
    vaultShow: build.query<Vault, VaultRef>({
      query: ({ cn, container }) =>
        getCommand({
          method: "vault_show",
          params: [
            [cn],
            { ...containerOptions(container), all: true, rights: true },
          ],
        }),
      transformResponse: (response: ShowResponse) =>
        apiToVault(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [VAULT_TAG],
    }),
    vaultAdd: build.mutation<Vault, VaultAddPayload>({
      query: (payload) => {
        const options: Record<string, unknown> = {
          ...containerOptions(payload.container),
          ipavaulttype: payload.ipavaulttype,
        };
        if (payload.description) options.description = payload.description;
        if (payload.ipavaultsalt) {
          options.ipavaultsalt = b64(payload.ipavaultsalt);
        }
        if (payload.ipavaultpublickey) {
          options.ipavaultpublickey = b64(
            base64Encode(utf8Encode(payload.ipavaultpublickey))
          );
        }
        return getCommand({
          method: "vault_add_internal",
          params: [[payload.cn], options],
        });
      },
      transformResponse: (response: ShowResponse) =>
        apiToVault(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [VAULT_TAG, CONTAINER_TAG],
    }),
    vaultMod: build.mutation<Vault, VaultModPayload>({
      query: (payload) => {
        const options: Record<string, unknown> = {
          ...containerOptions(payload.container),
        };
        if (payload.description !== undefined) {
          options.description = payload.description;
        }
        if (payload.ipavaultsalt !== undefined) {
          options.ipavaultsalt = b64(payload.ipavaultsalt);
        }
        if (payload.ipavaultpublickey !== undefined) {
          options.ipavaultpublickey = b64(
            base64Encode(utf8Encode(payload.ipavaultpublickey))
          );
        }
        return getCommand({
          method: "vault_mod_internal",
          params: [[payload.cn], options],
        });
      },
      transformResponse: (response: ShowResponse) =>
        apiToVault(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [VAULT_TAG],
    }),
    /** Batch vault_del; the caller checks the per-vault errors. */
    vaultDelete: build.mutation<BatchRPCResponse, VaultRef[]>({
      query: (vaults) =>
        getBatchCommand(
          vaults.map(
            (v): Command => ({
              method: "vault_del",
              params: [[v.cn], containerOptions(v.container)],
            })
          )
        ),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [VAULT_TAG],
    }),
    vaultMemberMod: build.mutation<
      VaultMemberModResult,
      VaultRef & {
        relation: MemberRelation;
        action: "add" | "remove";
        kind: MemberKind;
        names: string[];
      }
    >({
      query: ({ cn, container, relation, action, kind, names }) =>
        getCommand({
          method: `vault_${action}_${relation}`,
          params: [
            [cn],
            { ...containerOptions(container), [memberOption(kind)]: names },
          ],
        }),
      transformResponse: toMemberModResult,
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [VAULT_TAG],
    }),
    vaultArchiveInternal: build.mutation<null, VaultArchivePayload>({
      query: (p) =>
        getCommand({
          method: "vault_archive_internal",
          params: [
            [p.cn],
            {
              ...containerOptions(p.container),
              session_key: b64(p.sessionKey),
              vault_data: b64(p.vaultData),
              nonce: b64(p.nonce),
              wrapping_algo: p.wrappingAlgo,
            },
          ],
        }),
      transformResponse: () => null,
      extraOptions: { rejectRpcErrors: true },
    }),
    vaultRetrieveInternal: build.mutation<
      VaultRetrieveResult,
      VaultRetrievePayload
    >({
      query: (p) =>
        getCommand({
          method: "vault_retrieve_internal",
          params: [
            [p.cn],
            {
              ...containerOptions(p.container),
              session_key: b64(p.sessionKey),
              wrapping_algo: p.wrappingAlgo,
            },
          ],
        }),
      transformResponse: (response: ShowResponse) => ({
        vaultData: bytesValueToBase64(response.result.result.vault_data),
        nonce: bytesValueToBase64(response.result.result.nonce),
      }),
      extraOptions: { rejectRpcErrors: true },
    }),
    vaultConfigShow: build.query<VaultConfig, void>({
      query: () => getCommand({ method: "vaultconfig_show", params: [[], {}] }),
      transformResponse: (response: ShowResponse) => {
        const r = response.result.result;
        return {
          transportCert: bytesValueToBase64(r.transport_cert),
          kraServers: Array.isArray(r.kra_server_server)
            ? (r.kra_server_server as string[])
            : [],
          wrappingDefaultAlgorithm:
            typeof r.wrapping_default_algorithm === "string"
              ? r.wrapping_default_algorithm
              : undefined,
          wrappingSupportedAlgorithms: Array.isArray(
            r.wrapping_supported_algorithms
          )
            ? (r.wrapping_supported_algorithms as string[])
            : undefined,
        };
      },
      extraOptions: { rejectRpcErrors: true },
      providesTags: [CONFIG_TAG],
    }),
    vaultKraIsEnabled: build.query<boolean, void>({
      query: () => getCommand({ method: "kra_is_enabled", params: [[], {}] }),
      transformResponse: (response: { result: { result: unknown } }) =>
        response.result.result === true,
      extraOptions: { rejectRpcErrors: true },
      providesTags: [CONFIG_TAG],
    }),
    vaultContainerShow: build.query<VaultContainerEntry, VaultContainer>({
      query: (container) =>
        getCommand({
          method: "vaultcontainer_show",
          params: [
            [],
            { ...containerOptions(container), all: true, rights: true },
          ],
        }),
      transformResponse: (response: ShowResponse) =>
        apiToVaultContainer(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [CONTAINER_TAG],
    }),
    vaultContainerOwnerMod: build.mutation<
      VaultMemberModResult,
      {
        container: VaultContainer;
        action: "add" | "remove";
        kind: MemberKind;
        names: string[];
      }
    >({
      query: ({ container, action, kind, names }) =>
        getCommand({
          method: `vaultcontainer_${action}_owner`,
          params: [
            [],
            { ...containerOptions(container), [memberOption(kind)]: names },
          ],
        }),
      transformResponse: toMemberModResult,
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [CONTAINER_TAG],
    }),
    vaultContainerDelete: build.mutation<null, VaultContainer>({
      query: (container) =>
        getCommand({
          method: "vaultcontainer_del",
          params: [[], containerOptions(container)],
        }),
      transformResponse: () => null,
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [CONTAINER_TAG, VAULT_TAG],
    }),
    /**
     * Names of users, groups or services for selectors (pkey_only, the
     * configured search size limit; truncation is reported centrally).
     */
    vaultPrincipalSearch: build.query<
      string[],
      { kind: MemberKind; criteria: string; sizeLimit: number }
    >({
      query: ({ kind, criteria, sizeLimit }) =>
        getCommand({
          method: `${kind}_find`,
          params: [[criteria], { pkey_only: true, sizelimit: sizeLimit }],
        }),
      transformResponse: (response: FindRPCResponse, _meta, { kind }) => {
        const attr =
          kind === "user"
            ? "uid"
            : kind === "group"
              ? "cn"
              : "krbprincipalname";
        return (
          response.result.result as unknown as Record<string, unknown>[]
        ).map((e) => {
          const v = e[attr];
          return String(Array.isArray(v) ? v[0] : (v ?? ""));
        });
      },
      extraOptions: { rejectRpcErrors: true },
      providesTags: (_result, _error, { kind }) => [ipaObjectTag(kind)],
    }),
  }),
  overrideExisting: false,
});

export const {
  useVaultFindQuery,
  useVaultShowQuery,
  useVaultAddMutation,
  useVaultModMutation,
  useVaultDeleteMutation,
  useVaultMemberModMutation,
  useVaultArchiveInternalMutation,
  useVaultRetrieveInternalMutation,
  useVaultConfigShowQuery,
  useLazyVaultConfigShowQuery,
  useVaultKraIsEnabledQuery,
  useVaultContainerShowQuery,
  useVaultContainerOwnerModMutation,
  useVaultContainerDeleteMutation,
  useVaultPrincipalSearchQuery,
} = vaultsApi;
