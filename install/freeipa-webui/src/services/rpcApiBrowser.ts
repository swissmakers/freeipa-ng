/**
 * Endpoints of the API browser ("api-browser" area, legacy
 * plugins/api_browser.js). Only IPA introspection commands (API.txt):
 *
 * - apiBrowserCommands: command_find --all (name, doc, topic, object class,
 *   method, excluded contexts and param names of every command)
 * - apiBrowserTopics:   topic_find (help topics with their doc)
 * - apiBrowserCommand:  batch of json_metadata --command=<name> (args and
 *   options as the legacy browser shows them), param_find <name> --all
 *   (default_from_param, sensitive) and output_find <name> --all
 * - apiBrowserClass:    batch of class_show <object> --all (schema name and
 *   all params of an object, including the attributes that only appear in
 *   results) and param_find <object> --all (their schema)
 *
 * Objects and their params come from the shared json_metadata
 * --object=all (`useGetObjectMetadataQuery`).
 *
 * The API only changes with the server version (the application reloads
 * when it changes), so the results are cached for an hour.
 */
import { api, Command, getBatchCommand, getCommand } from "./rpc";
import { getRpcError, IPA_ERROR_CODES, toIpaRpcQueryError } from "./rpcErrors";
import {
  ApiClassSchema,
  ApiCommandMetadata,
  ApiCommandSummary,
  ApiOutput,
  ApiTopicSummary,
  mergeSchemaParams,
  toClassSchema,
  toCommandMetadata,
  toCommandSummary,
  toOutput,
  toTopicSummary,
} from "src/utils/apiBrowserUtils";

/** Introspection data does not change while the application runs. */
const ONE_HOUR = 3600;

interface FindResponse {
  result: { result: Record<string, unknown>[] };
}

type BatchItem = Record<string, unknown> & {
  result?: Record<string, unknown>[] | Record<string, unknown>;
  commands?: Record<string, Record<string, unknown>>;
};

const asEntries = (value: unknown): Record<string, unknown>[] =>
  Array.isArray(value) ? value : [];

interface BatchResponse {
  result: { results: BatchItem[] };
}

/** Command details: undefined `metadata` means the command does not exist. */
interface ApiCommandDetails {
  metadata?: ApiCommandMetadata;
  outputs: ApiOutput[];
}

const byName = <T extends { name: string }>(a: T, b: T) =>
  a.name.localeCompare(b.name);

const apiBrowserApi = api.injectEndpoints({
  endpoints: (build) => ({
    apiBrowserCommands: build.query<ApiCommandSummary[], void>({
      query: () =>
        getCommand({ method: "command_find", params: [[], { all: true }] }),
      transformResponse: (response: FindResponse) =>
        (response.result?.result ?? []).map(toCommandSummary).sort(byName),
      extraOptions: { rejectRpcErrors: true },
      keepUnusedDataFor: ONE_HOUR,
    }),
    apiBrowserTopics: build.query<ApiTopicSummary[], void>({
      query: () => getCommand({ method: "topic_find", params: [[], {}] }),
      transformResponse: (response: FindResponse) =>
        (response.result?.result ?? []).map(toTopicSummary).sort(byName),
      extraOptions: { rejectRpcErrors: true },
      keepUnusedDataFor: ONE_HOUR,
    }),
    apiBrowserCommand: build.query<ApiCommandDetails, string>({
      async queryFn(name, _api, _extraOptions, baseQuery) {
        const commands: Command[] = [
          { method: "json_metadata", params: [[], { command: name }] },
          { method: "param_find", params: [[name], { all: true }] },
          { method: "output_find", params: [[name], { all: true }] },
        ];
        const response = await baseQuery(getBatchCommand(commands));
        if (response.error) return { error: response.error };
        const [metadataItem, paramsItem, outputsItem] =
          (response.data as BatchResponse).result?.results ?? [];
        // json_metadata is essential; param_find and output_find only add
        // details, so their errors are ignored
        const metadataError = getRpcError(metadataItem);
        if (metadataError) {
          return { error: toIpaRpcQueryError(metadataError) };
        }
        const raw = metadataItem?.commands?.[name];
        const schemaParams = getRpcError(paramsItem)
          ? []
          : asEntries(paramsItem?.result);
        const outputs = getRpcError(outputsItem)
          ? []
          : asEntries(outputsItem?.result);
        let metadata: ApiCommandMetadata | undefined;
        if (raw) {
          metadata = toCommandMetadata(raw);
          metadata.takes_args = mergeSchemaParams(
            metadata.takes_args,
            schemaParams
          );
          metadata.takes_options = mergeSchemaParams(
            metadata.takes_options,
            schemaParams
          );
        }
        return { data: { metadata, outputs: outputs.map(toOutput) } };
      },
      extraOptions: { rejectRpcErrors: true },
      keepUnusedDataFor: ONE_HOUR,
    }),
    apiBrowserClass: build.query<ApiClassSchema, string>({
      async queryFn(name, _api, _extraOptions, baseQuery) {
        const commands: Command[] = [
          { method: "class_show", params: [[name], { all: true }] },
          { method: "param_find", params: [[name], { all: true }] },
        ];
        const response = await baseQuery(getBatchCommand(commands));
        if (response.error) return { error: response.error };
        const [classItem, paramsItem] =
          (response.data as BatchResponse).result?.results ?? [];
        const classError = getRpcError(classItem);
        if (classError && classError.code !== IPA_ERROR_CODES.NOT_FOUND) {
          return { error: toIpaRpcQueryError(classError) };
        }
        const entry =
          classError || !classItem?.result || Array.isArray(classItem.result)
            ? undefined
            : classItem.result;
        const schema = getRpcError(paramsItem)
          ? []
          : asEntries(paramsItem?.result);
        return { data: toClassSchema(entry, schema) };
      },
      extraOptions: { rejectRpcErrors: true },
      keepUnusedDataFor: ONE_HOUR,
    }),
  }),
  overrideExisting: false,
});

export const {
  useApiBrowserCommandsQuery,
  useApiBrowserTopicsQuery,
  useApiBrowserCommandQuery,
  useApiBrowserClassQuery,
} = apiBrowserApi;
