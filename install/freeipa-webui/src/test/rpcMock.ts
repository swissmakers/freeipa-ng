/**
 * Test double of the IPA server for unit tests (vitest + jsdom).
 *
 * It replaces `fetch` and answers JSON-RPC requests (POST /ipa/session/json,
 * including `batch`) with per-command handlers, plus the session login
 * endpoints. Every command is recorded, so tests can assert the exact
 * request shape (method, args, options, API version).
 *
 *   const server = mockIpaServer({
 *     handlers: {
 *       vault_find: () => findOutput([{ cn: ["v1"] }]),
 *       vault_show: ([cn]) => showOutput({ cn: [cn] }),
 *       vault_del: () => rpcError(4001, "NotFound", "vault not found"),
 *     },
 *   });
 *   ...render, interact...
 *   expect(server.callsOf("vault_find")[0].options.sizelimit).toBe(0);
 *   server.restore();
 */
import { vi } from "vitest";

export interface RecordedCall {
  method: string;
  args: unknown[];
  options: Record<string, unknown>;
  /** `version` option as sent (batch sub-commands inherit the batch's). */
  version?: string;
  /** Sub-command of a batch. */
  inBatch: boolean;
}

export interface RpcErrorValue {
  __ipaRpcError: true;
  code: number;
  name: string;
  message: string;
  data?: Record<string, unknown>;
}

/** Return this from a handler to answer with a JSON-RPC error. */
export const rpcError = (
  code: number,
  name: string,
  message: string,
  data: Record<string, unknown> = {}
): RpcErrorValue => ({ __ipaRpcError: true, code, name, message, data });

/**
 * Answers one command. It may return a promise to delay the answer, for
 * example to hold a refetch while the test checks the page in between.
 */
export type RpcHandler = (
  args: unknown[],
  options: Record<string, unknown>
) => unknown;

export interface HoldableHandler {
  handler: RpcHandler;
  /** Answer the next requests only on `release()`. */
  hold: () => void;
  /** Send the held answers and stop holding. */
  release: () => void;
  /** Number of requests waiting for `release()`. */
  held: () => number;
}

/**
 * Wraps a handler so a test can hold its answers, e.g. the refetch of the
 * details after a save. The answer is computed when the request arrives
 * (the server state of that moment) and sent on `release()`.
 */
export const holdableHandler = (handler: RpcHandler): HoldableHandler => {
  let holding = false;
  let waiting: (() => void)[] = [];
  return {
    handler: (args, options) => {
      const out = handler(args, options);
      if (!holding) return out;
      return new Promise((resolve) => waiting.push(() => resolve(out)));
    },
    hold: () => {
      holding = true;
    },
    release: () => {
      holding = false;
      const answers = waiting;
      waiting = [];
      answers.forEach((answer) => answer());
    },
    held: () => waiting.length,
  };
};

/** Output of a `<obj>_find` command. */
export const findOutput = (
  entries: Record<string, unknown>[],
  extra: { truncated?: boolean; summary?: string } = {}
) => ({
  result: entries,
  count: entries.length,
  truncated: extra.truncated ?? false,
  summary: extra.summary ?? `${entries.length} entries matched`,
});

/** Output of a `<obj>_show` / `_mod` / `_add` command. */
export const showOutput = (entry: Record<string, unknown>, value = "") => ({
  result: entry,
  value,
  summary: null,
});

export interface MockIpaServerOptions {
  handlers?: Record<string, RpcHandler>;
  apiVersion?: string;
  serverVersion?: string;
  principal?: string;
  /** Answer JSON-RPC with HTTP 401 (session expired / not logged in). */
  unauthorized?: boolean;
  /** Result of GET /ipa/session/login_kerberos. */
  kerberosOk?: boolean;
  /** Result of POST /ipa/session/login_password. */
  passwordLogin?: (
    user: string,
    password: string
  ) => { ok: boolean; reason?: string };
  /**
   * Other (non JSON-RPC) endpoints by path, for example the form endpoints
   * of the login pages ("/ipa/session/change_password"). The handler gets
   * the urlencoded form of a POST, or the query of a GET.
   */
  endpoints?: Record<
    string,
    (form: URLSearchParams, request: Request) => Response
  >;
}

export interface MockIpaServer {
  /** All JSON-RPC commands received, batch sub-commands flattened. */
  calls: RecordedCall[];
  callsOf: (method: string) => RecordedCall[];
  /** Raw requests (URL + method), including login endpoints. */
  requests: { url: string; method: string }[];
  /** Methods without handler (answered with an error). */
  unhandled: string[];
  setUnauthorized: (value: boolean) => void;
  setPrincipal: (principal: string) => void;
  setServerVersion: (version: string) => void;
  restore: () => void;
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

const isRpcError = (value: unknown): value is RpcErrorValue =>
  typeof value === "object" &&
  value !== null &&
  (value as RpcErrorValue).__ipaRpcError === true;

export const mockIpaServer = (
  options: MockIpaServerOptions = {}
): MockIpaServer => {
  const apiVersion = options.apiVersion ?? "2.257";
  let serverVersion = options.serverVersion ?? "4.13.4";
  let principal = options.principal ?? "admin@IPA.TEST";
  let unauthorized = options.unauthorized ?? false;

  const calls: RecordedCall[] = [];
  const requests: { url: string; method: string }[] = [];
  const unhandled: string[] = [];

  const handlers: Record<string, RpcHandler> = {
    ping: () => ({
      summary: `IPA server version ${serverVersion}. API version ${apiVersion}`,
    }),
    ...options.handlers,
  };

  const execute = (
    method: string,
    args: unknown[],
    opts: Record<string, unknown>
  ) => {
    const name = method.replace(/\/\d+$/, "");
    const handler = handlers[name];
    if (!handler) {
      unhandled.push(name);
      return rpcError(901, "CommandError", `unknown command '${name}'`);
    }
    return handler(args, opts);
  };

  const spy = vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const request =
          input instanceof Request ? input : new Request(String(input), init);
        const url = new URL(request.url);
        requests.push({ url: url.pathname, method: request.method });

        if (url.pathname === "/ipa/session/login_kerberos") {
          if (options.kerberosOk) {
            unauthorized = false;
            return new Response("", { status: 200 });
          }
          return new Response("", { status: 401 });
        }
        if (url.pathname === "/ipa/session/login_password") {
          const form = new URLSearchParams(await request.text());
          const outcome = options.passwordLogin?.(
            form.get("user") ?? "",
            form.get("password") ?? ""
          ) ?? { ok: false, reason: "invalid-password" };
          if (outcome.ok) {
            unauthorized = false;
            return new Response("", { status: 200 });
          }
          return new Response("", {
            status: 401,
            headers: outcome.reason
              ? { "X-IPA-Rejection-Reason": outcome.reason }
              : {},
          });
        }
        const endpoint = options.endpoints?.[url.pathname];
        if (endpoint) {
          const form =
            request.method === "GET"
              ? url.searchParams
              : new URLSearchParams(await request.text());
          return endpoint(form, request);
        }
        if (url.pathname !== "/ipa/session/json") {
          return new Response("Not found", { status: 404 });
        }
        if (unauthorized) {
          return new Response("<html>Unauthorized</html>", {
            status: 401,
            headers: { "Content-Type": "text/html" },
          });
        }

        const body = (await request.json()) as {
          method: string;
          params?: unknown[];
        };
        const [args = [], opts = {}] = (body.params ?? []) as [
          unknown[],
          Record<string, unknown>,
        ];
        // Like IPA: a command without version runs with the server's version
        // and reports it in a VersionMissing message
        const withVersionMessage = (result: unknown) =>
          opts.version === undefined &&
          result !== null &&
          typeof result === "object" &&
          !isRpcError(result)
            ? {
                ...(result as Record<string, unknown>),
                messages: [
                  {
                    type: "warning",
                    name: "VersionMissing",
                    code: 13001,
                    message: `API Version number was not sent, forward compatibility not guaranteed. Assuming server's API version, ${apiVersion}`,
                    data: { server_version: apiVersion },
                  },
                ],
              }
            : result;
        const envelope = (result: unknown) => {
          if (isRpcError(result)) {
            return json({
              result: null,
              error: {
                code: result.code,
                name: result.name,
                message: result.message,
                data: result.data ?? {},
              },
              id: null,
              principal,
              version: serverVersion,
            });
          }
          return json({
            result,
            error: null,
            id: null,
            principal,
            version: serverVersion,
          });
        };

        if (body.method === "batch") {
          calls.push({
            method: "batch",
            args,
            options: opts,
            version: opts.version as string | undefined,
            inBatch: false,
          });
          const pending = (
            args as { method: string; params?: unknown[] }[]
          ).map(async (cmd) => {
            const [subArgs = [], subOpts = {}] = (cmd.params ?? []) as [
              unknown[],
              Record<string, unknown>,
            ];
            calls.push({
              method: cmd.method.replace(/\/\d+$/, ""),
              args: subArgs,
              options: subOpts,
              version: (subOpts.version ?? opts.version) as string | undefined,
              inBatch: true,
            });
            const out = await execute(cmd.method, subArgs, subOpts);
            if (isRpcError(out)) {
              return {
                error: out.message,
                error_code: out.code,
                error_name: out.name,
                error_kw: out.data ?? {},
              };
            }
            return { ...(out as Record<string, unknown>), error: null };
          });
          const results = await Promise.all(pending);
          return envelope(
            withVersionMessage({ count: results.length, results })
          );
        }

        calls.push({
          method: body.method.replace(/\/\d+$/, ""),
          args,
          options: opts,
          version: opts.version as string | undefined,
          inBatch: false,
        });
        return envelope(
          withVersionMessage(await execute(body.method, args, opts))
        );
      }
    );

  return {
    calls,
    callsOf: (method) => calls.filter((c) => c.method === method),
    requests,
    unhandled,
    setUnauthorized: (value) => {
      unauthorized = value;
    },
    setPrincipal: (value) => {
      principal = value;
    },
    setServerVersion: (value) => {
      serverVersion = value;
    },
    restore: () => spy.mockRestore(),
  };
};
