# RPC layer (baseQuery, API version, session, errors, tags)

All server communication goes through the RTK Query `api` of
`src/services/rpc.ts`, whose single baseQuery is
`src/services/ipaBaseQuery.ts`. The UI talks **only** to the IPA JSON-RPC API
(`POST /ipa/session/json`) and the session login endpoints.

## What the baseQuery does for every JSON-RPC request

| Concern | Behaviour |
|---|---|
| API version | The server's API version is written into the command options and into every sub-command of a `batch`. It is learned from the first response (IPA answers a command without version with a `VersionMissing` message carrying `server_version`) or from `env.api_version` of the initial batch; until then no version is sent, so the server uses its own. A `version` set by the caller (`API_VERSION_BACKUP`, `state.global.environment.api_version`) is **replaced**. No extra request is needed. |
| Session expiry (HTTP 401) | Silent Kerberos login (`/ipa/session/login_kerberos`) unless the user logged out explicitly; otherwise the re-authentication dialog (`ReauthModal`) opens while the request waits; after login the request (and every other request that failed meanwhile) is repeated. Cancelling logs out. Before the first login no dialog is shown (the login page handles it). |
| Server identity | The `version` and `principal` of the first response are remembered; a later change (server upgraded, other user logged in) reloads the application (legacy `rpc.js` behaviour). |
| Truncated results | `truncated: true` in a find result (or in a batch item) shows the legacy warning *"Query returned more results than the configured size limit…"* once and sets `meta.truncated`. Opt out per endpoint: `extraOptions: { suppressTruncationWarning: true }`. |
| JSON-RPC errors | Default (compatible with existing pages): returned as data (`data.error`). New endpoints should use `extraOptions: { rejectRpcErrors: true }`: the error is then an RTK error `{ status: "CUSTOM_ERROR", error: "<name>: <message>", data: IpaRpcError }`. |
| Language | `Accept-Language` = UI language, so server messages match the UI. |

Helpers in `src/services/rpcErrors.ts` work for every error shape:
`describeError(error)` (translated human message), `getRpcError(x)`,
`getBatchRpcErrors(batchResponse)`, `isIpaRpcQueryError(error)`,
`getHttpStatus(error)`, `IPA_ERROR_CODES`.

Never implement your own 401/reload handling and never call
`window.location.reload()` on errors (the old pages did; they now show the
error with `useApiError`).

## Endpoint pattern for an area: `src/services/rpc<Area>.ts`

```ts
import { api, Command, getBatchCommand, getCommand, ipaObjectTag } from "./rpc";
import { FindRPCResponse, BatchRPCResponse } from "./rpc";

const vaultsApi = api.injectEndpoints({
  endpoints: (build) => ({
    vaultFind: build.query<FindRPCResponse, { searchValue: string; type: "user" | "service" | "shared" }>({
      query: ({ searchValue, type }) =>
        getCommand({
          method: "vault_find",
          // no `version`; sizelimit 0 for paginated lists (see below)
          params: [[searchValue], { [type === "shared" ? "shared" : type]: true, sizelimit: 0 }],
        }),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [ipaObjectTag("vault")],
    }),
    vaultDelete: build.mutation<BatchRPCResponse, string[]>({
      query: (cns) =>
        getBatchCommand(cns.map((cn): Command => ({ method: "vault_del", params: [[cn], {}] }))),
      invalidatesTags: [ipaObjectTag("vault")],
    }),
  }),
  overrideExisting: false,
});

export const { useVaultFindQuery, useVaultDeleteMutation } = vaultsApi;
```

Rules:

- One file per area or entity, always `api.injectEndpoints` (never edit
  `rpc.ts`). Endpoint names must be unique app wide: prefix them with the
  entity (`vaultFind`, `caaclShow`).
- Do not pass a version (`getBatchCommand(commands)`; the second argument is
  ignored). `GenericPayload.apiVersion` is deprecated and ignored.
- Tags: `ipaObjectTag("<ipa object>")` (`{ type: "IpaObject", id }`).
  Queries provide the tag of their object, mutations invalidate it. The
  generic `simpleMutCommand` / `batchMutCommand` invalidate the object of
  their command automatically (`vault_mod` → `vault`). If you need finer
  tags use `api.enhanceEndpoints({ addTagTypes: ["Vault"] })` in your file.
- Caching: like upstream, data of unmounted components is dropped
  (`keepUnusedDataFor: 0`) and mounting does not refetch an entry another
  component uses. Mounted queries stay fresh through tag invalidation. An
  endpoint whose tags are complete may cache longer
  (`keepUnusedDataFor: 300` on the endpoint); `json_metadata` is cached
  for an hour.
- Size limits: paginated main pages request `sizelimit: 0` (all primary
  keys, like the legacy search facets) and slice client side. Adders,
  selectors and dropdowns use `useSearchSizeLimit()` (the configured
  "Search size limit" of IPA, `sizeLimit` + `stopIdx`), never a hard-coded
  number. Truncation is reported by the baseQuery.
- For request shapes see `API.txt` (the only source of truth) and
  `_reference/analysis/webui-parity.md` §C.4.

## Initial data (`state.global`)

`userMetadata` (`src/services/rpcAuth.ts`) runs `config_show, whoami, env,
dns_is_enabled, trustconfig_show, domainlevel_get, ca_is_enabled,
vaultconfig_show, kra_is_enabled` plus `<whoami object>_show --all` and fills
`state.global`: `ipaServerConfiguration`, `environment` (`version`,
`api_version`, `realm`, `domain`, ...), `loggedInUser` (primary key of the
identity), `identity`, `profile`, and the feature flags `dnsIsEnabled`,
`caIsEnabled`, `kraIsEnabled`, `trustIsEnabled`. Read them through
`useConfigurationSettings()` / `useAppSelector`.
