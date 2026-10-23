/**
 * Helpers of the API browser (legacy plugins/api_browser.js,
 * widgets/APIBrowserWidget.js and widgets/browser_widgets.js).
 *
 * Data sources (all IPA introspection commands, see API.txt):
 * - json_metadata --object=all     objects and their params (shared,
 *                                   cached app wide)
 * - json_metadata --command=<name> args and options of one command
 * - command_find --all             all commands with doc, topic, object
 *                                   class, method name and param names
 * - param_find <command> --all     schema view of the params (adds
 *                                   default_from_param and sensitive)
 * - output_find <command> --all    the output members of a command
 * - topic_find                     help topics (`ipa help <topic>`)
 * - class_show <object> --all      schema name of an object and all its
 *                                   params, including the attributes that
 *                                   only appear in results (memberships)
 * - param_find <object> --all      schema view of those params
 */

/** Kinds of items the browser shows (legacy `type`). */
export type ApiItemType = "command" | "object" | "param" | "topic";

/** Route path of the page (menu id). */
export const API_BROWSER_PATH = "api-browser";

/** Items shown when only a type is given (legacy show_default_*). */
export const DEFAULT_ITEMS: Record<"command" | "object" | "topic", string> = {
  command: "user_show",
  object: "user",
  topic: "user",
};

/**
 * Options every command takes; the legacy browser lists them separately as
 * "Common options".
 */
export const COMMON_OPTIONS = [
  "all",
  "rights",
  "raw",
  "version",
  "addattr",
  "setattr",
  "delattr",
  "getattr",
  "timelimit",
  "sizelimit",
  "pkey_only",
];

/** A command or object parameter (json_metadata, merged with param_find). */
export interface ApiParam {
  name: string;
  cli_name?: string;
  cli_metavar?: string;
  label?: string;
  doc?: string;
  type?: string;
  class?: string;
  required?: boolean;
  multivalue?: boolean;
  primary_key?: boolean;
  autofill?: boolean;
  attribute?: boolean;
  deprecated?: boolean;
  deprecated_cli_aliases?: string[];
  default?: unknown;
  /** Params the default value is computed from (legacy json_metadata). */
  default_from?: string[];
  /** Same, from the API schema (param_find). */
  default_from_param?: string[];
  /** Value is a secret (param_find). */
  sensitive?: boolean;
  values?: unknown[];
  minlength?: number;
  maxlength?: number;
  pattern?: string;
  pattern_errmsg?: string;
  minvalue?: number | string;
  maxvalue?: number | string;
  precision?: number;
  option_group?: string;
  flags?: string[];
  exclude?: string[];
  include?: string[];
  /**
   * Set by the browser (not the server): an attribute of the object's
   * schema (class_show) that commands return but do not take.
   */
  outputOnly?: boolean;
}

/** One entry of command_find. */
export interface ApiCommandSummary {
  name: string;
  doc: string;
  /** Help topic, e.g. "user" (topic_topic "user/1"). */
  topic?: string;
  /** Object the command belongs to (obj_class "user/1"). */
  object?: string;
  /** Method of the object (attr_name), e.g. "show". */
  method?: string;
  /** Contexts the command is not available in (e.g. "cli"). */
  exclude: string[];
  /** Names of all its params (args and options). */
  params: string[];
}

/** One entry of topic_find. */
export interface ApiTopicSummary {
  name: string;
  doc: string;
  /** Parent topic, e.g. "hbac" for "hbacrule". */
  parent?: string;
}

/** json_metadata of a command. */
export interface ApiCommandMetadata {
  name: string;
  doc?: string;
  NO_CLI?: boolean;
  takes_args: ApiParam[];
  takes_options: ApiParam[];
}

/** One entry of output_find. */
export interface ApiOutput {
  name: string;
  type?: string;
  doc?: string;
  required?: boolean;
  multivalue?: boolean;
}

/** json_metadata of an object (entity). */
export interface ApiObjectMetadata {
  name: string;
  label?: string;
  label_singular?: string;
  doc?: string;
  parent_object?: string;
  primary_key?: string;
  container_dn?: string;
  object_class?: string | string[];
  object_class_config?: string;
  object_name?: string;
  object_name_plural?: string;
  uuid_attribute?: string;
  rdn_attribute?: string;
  bindable?: boolean;
  can_have_permissions?: boolean;
  aciattrs?: string[];
  default_attributes?: string[];
  hidden_attributes?: string[];
  attribute_members?: Record<string, unknown>;
  relationships?: Record<string, unknown>;
  methods?: string[];
  takes_params: ApiParam[];
  only_webui?: boolean;
}

export type ApiObjectsMap = Record<string, ApiObjectMetadata>;

/** Schema of an object (class_show + param_find <object>). */
export interface ApiClassSchema {
  /** false: the server has no class of this name. */
  found: boolean;
  /** Versioned name, e.g. "user/1". */
  fullName?: string;
  /** Names of all params of the class, in schema order. */
  params: string[];
  /** param_find entries of these params. */
  schema: Record<string, unknown>[];
}

/** "user/1" -> "user" */
export const stripVersion = (fullName: unknown): string | undefined =>
  typeof fullName === "string" && fullName !== ""
    ? fullName.replace(/\/\d+$/, "")
    : undefined;

const asString = (value: unknown): string =>
  typeof value === "string" ? value : "";

const asStringList = (value: unknown): string[] =>
  Array.isArray(value)
    ? value.filter((v): v is string => typeof v === "string")
    : typeof value === "string" && value !== ""
      ? [value]
      : [];

/**
 * A param of json_metadata. Old-style params are plain strings with a
 * cardinality suffix (`env` takes "variables*"): '?' optional, '*' optional
 * and multivalued, '+' required and multivalued.
 */
export const normalizeParam = (raw: unknown): ApiParam => {
  if (typeof raw === "string") {
    const suffix = raw.slice(-1);
    const hasSuffix = ["?", "*", "+"].includes(suffix);
    const name = hasSuffix ? raw.slice(0, -1) : raw;
    return {
      name,
      cli_name: name,
      required: !hasSuffix || suffix === "+",
      multivalue: suffix === "*" || suffix === "+",
    };
  }
  const param = (raw ?? {}) as ApiParam;
  return { ...param, name: asString(param.name) };
};

export const toCommandSummary = (
  entry: Record<string, unknown>
): ApiCommandSummary => ({
  name: asString(entry.name),
  doc: asString(entry.doc),
  topic: stripVersion(entry.topic_topic),
  object: stripVersion(entry.obj_class),
  method: asString(entry.attr_name) || undefined,
  exclude: asStringList(entry.exclude),
  params: asStringList(entry.params_param),
});

export const toTopicSummary = (
  entry: Record<string, unknown>
): ApiTopicSummary => ({
  name: asString(entry.name),
  doc: asString(entry.doc),
  parent: stripVersion(entry.topic_topic),
});

export const toCommandMetadata = (
  raw: Record<string, unknown>
): ApiCommandMetadata => ({
  name: asString(raw.name),
  doc: asString(raw.doc) || undefined,
  NO_CLI: raw.NO_CLI === true,
  takes_args: (Array.isArray(raw.takes_args) ? raw.takes_args : []).map(
    normalizeParam
  ),
  takes_options: (Array.isArray(raw.takes_options)
    ? raw.takes_options
    : []
  ).map(normalizeParam),
});

/**
 * Adds what only the API schema (param_find) knows to the json_metadata
 * params: where a default value comes from and whether a value is secret.
 */
export const mergeSchemaParams = (
  params: ApiParam[],
  schema: Record<string, unknown>[]
): ApiParam[] => {
  const byName = new Map(schema.map((p) => [asString(p.name), p]));
  return params.map((param) => {
    const extra = byName.get(param.name);
    if (!extra) return param;
    const defaultFrom = asStringList(extra.default_from_param);
    return {
      ...param,
      default_from_param:
        defaultFrom.length > 0 ? defaultFrom : param.default_from_param,
      sensitive: extra.sensitive === true || param.sensitive,
    };
  });
};

/** class_show result (+ the param_find entries of the class). */
export const toClassSchema = (
  entry: Record<string, unknown> | undefined,
  schema: Record<string, unknown>[]
): ApiClassSchema => ({
  found: entry !== undefined,
  fullName: asString(entry?.full_name) || undefined,
  params: asStringList(entry?.params_param),
  schema,
});

/** A param as the API schema (param_find) describes it. */
export const toSchemaParam = (entry: Record<string, unknown>): ApiParam => {
  const param: ApiParam = {
    name: asString(entry.name),
    // the schema leaves out the defaults (required, single value)
    required: entry.required !== false,
    multivalue: entry.multivalue === true,
  };
  const text = (key: "type" | "label" | "doc" | "cli_name") => {
    const value = asString(entry[key]);
    if (value) param[key] = value;
  };
  const list = (key: "exclude" | "include" | "default_from_param") => {
    const value = asStringList(entry[key]);
    if (value.length > 0) param[key] = value;
  };
  text("type");
  text("label");
  text("doc");
  text("cli_name");
  list("exclude");
  list("include");
  list("default_from_param");
  if (entry.sensitive === true) param.sensitive = true;
  return param;
};

/**
 * Attributes of an object's schema that json_metadata does not list
 * because no command takes them: memberships (memberof_group) and computed
 * values (has_keytab). The legacy browser showed them as "Output Params"
 * of the commands; json_metadata no longer returns those.
 */
export const outputOnlyParams = (
  params: ApiParam[],
  classSchema: ApiClassSchema | undefined
): ApiParam[] => {
  if (!classSchema?.found) return [];
  const known = new Set(params.map((param) => param.name));
  const schema = new Map(
    classSchema.schema.map((entry) => [asString(entry.name), entry])
  );
  return classSchema.params
    .filter((name) => !known.has(name))
    .map((name) => ({
      ...toSchemaParam(schema.get(name) ?? { name }),
      outputOnly: true,
    }));
};

export const toOutput = (entry: Record<string, unknown>): ApiOutput => ({
  name: asString(entry.name),
  type: asString(entry.type) || undefined,
  doc: asString(entry.doc) || undefined,
  required: entry.required !== false,
  multivalue: entry.multivalue === true,
});

/** First line of a doc string (command and topic summaries). */
export const firstLine = (doc: string | undefined): string =>
  (doc ?? "").trim().split("\n")[0].trim();

/** Doc text without the leading/trailing blank lines and indentation. */
export const cleanDoc = (doc: string | undefined): string => {
  const lines = (doc ?? "").replace(/\t/g, "    ").split("\n");
  while (lines.length > 0 && lines[0].trim() === "") lines.shift();
  while (lines.length > 0 && lines[lines.length - 1].trim() === "") {
    lines.pop();
  }
  // Python docstrings indent all lines but the first: remove the common
  // indentation of the following lines
  const indents = lines
    .slice(1)
    .filter((line) => line.trim() !== "")
    .map((line) => line.length - line.trimStart().length);
  const common = indents.length > 0 ? Math.min(...indents) : 0;
  return lines
    .map((line, index) => (index === 0 ? line.trim() : line.slice(common)))
    .join("\n");
};

/**
 * Filter of the side panel. Like the legacy filter it accepts a case
 * insensitive regular expression; text that is not a valid expression is
 * matched literally.
 */
export const makeMatcher = (filter: string) => {
  const text = filter.trim();
  if (text === "") return () => true;
  let regex: RegExp | undefined;
  try {
    regex = new RegExp(text, "i");
  } catch {
    regex = undefined;
  }
  const lower = text.toLowerCase();
  return (...values: (string | undefined)[]) =>
    values.some((value) =>
      value === undefined
        ? false
        : regex
          ? regex.test(value)
          : value.toLowerCase().includes(lower)
    );
};

/** Objects to browse: all but the web UI-only ones, sorted by name. */
export const browsableObjects = (
  objects: ApiObjectsMap | undefined
): ApiObjectMetadata[] =>
  Object.entries(objects ?? {})
    .filter(([, object]) => !object.only_webui)
    .map(([name, object]) => ({ ...object, name: object.name || name }))
    .sort((a, b) => a.name.localeCompare(b.name));

export const getObject = (
  objects: ApiObjectsMap | undefined,
  name: string | undefined
): ApiObjectMetadata | undefined => {
  if (!name || !objects) return undefined;
  const object = objects[name];
  if (!object || object.only_webui) return undefined;
  return { ...object, name: object.name || name };
};

/** Params of an object (json_metadata takes_params). */
export const objectParams = (
  object: ApiObjectMetadata | undefined
): ApiParam[] =>
  (Array.isArray(object?.takes_params) ? object.takes_params : []).map(
    normalizeParam
  );

/** A displayable label (json_metadata uses "<name>" for unlabeled params). */
export const usableLabel = (label: string | undefined) =>
  label && !label.startsWith("<") ? label : undefined;

/**
 * Options of a command: the ones the server takes (legacy: include must name
 * "server", exclude must not), split into specific and common options.
 */
export const partitionOptions = (options: ApiParam[]) => {
  const specific: ApiParam[] = [];
  const common: ApiParam[] = [];
  for (const option of options) {
    if (option.include && !option.include.includes("server")) continue;
    if (option.exclude && option.exclude.includes("server")) continue;
    if (COMMON_OPTIONS.includes(option.name)) {
      common.push(option);
    } else {
      specific.push(option);
    }
  }
  return { specific, common };
};

/** CLI name of a command: user_show -> user-show */
export const cliCommandName = (name: string) => name.replace(/_/g, "-");

/** CLI option of a param: cli_name "principal_expiration" -> --principal-expiration */
export const cliOptionName = (param: ApiParam) => {
  const name = param.cli_name || param.name;
  return name ? "--" + name.replace(/_/g, "-") : "";
};

export const isCliCommand = (
  summary: ApiCommandSummary | undefined,
  metadata: ApiCommandMetadata | undefined
) => !metadata?.NO_CLI && !(summary?.exclude ?? []).includes("cli");

/** Synopsis of the CLI command: `ipa user-show LOGIN [options]`. */
export const cliSynopsis = (metadata: ApiCommandMetadata) => {
  const args = metadata.takes_args.map((arg) => {
    const metavar = (arg.cli_name || arg.name).toUpperCase();
    const value = arg.multivalue ? `${metavar}...` : metavar;
    return arg.required ? value : `[${value}]`;
  });
  return ["ipa", cliCommandName(metadata.name), ...args, "[options]"].join(" ");
};

/**
 * Example JSON-RPC request (POST /ipa/session/json): placeholders for the
 * positional arguments and the required options without a default value.
 */
export const jsonRpcExample = (
  metadata: ApiCommandMetadata,
  apiVersion: string | undefined
) => {
  const placeholder = (param: ApiParam) => {
    const value = `<${param.name}>`;
    return param.multivalue ? [value] : value;
  };
  const args = metadata.takes_args
    .filter((arg) => arg.required)
    .map(placeholder);
  const options: Record<string, unknown> = {};
  for (const option of partitionOptions(metadata.takes_options).specific) {
    if (option.required && !option.autofill) {
      options[option.name] = placeholder(option);
    }
  }
  if (apiVersion) options.version = apiVersion;
  // One line for the arguments and each option, like the IPA docs
  const optionLines = Object.entries(options).map(
    ([name, value]) => `      ${JSON.stringify(name)}: ${JSON.stringify(value)}`
  );
  return [
    "{",
    `  "method": ${JSON.stringify(metadata.name)},`,
    '  "params": [',
    `    ${JSON.stringify(args)},`,
    optionLines.length > 0
      ? ["    {", optionLines.join(",\n"), "    }"].join("\n")
      : "    {}",
    "  ]",
    "}",
  ].join("\n");
};

/** Value of a param property as text (legacy: booleans, lists, JSON). */
export const formatValue = (value: unknown): string => {
  if (value === null || value === undefined) return "";
  if (Array.isArray(value)) return value.map(formatValue).join(", ");
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
};

/** Flags shown next to a param name. */
export type ParamFlag =
  | "required"
  | "multivalued"
  | "primaryKey"
  | "sensitive"
  | "deprecated"
  | "outputOnly";

export const paramFlags = (param: ApiParam): ParamFlag[] => {
  const flags: ParamFlag[] = [];
  if (param.outputOnly) flags.push("outputOnly");
  // "required" means required as input; it says nothing about output
  if (param.required && !param.outputOnly) flags.push("required");
  if (param.multivalue) flags.push("multivalued");
  if (param.primary_key) flags.push("primaryKey");
  if (param.sensitive) flags.push("sensitive");
  if (param.deprecated) flags.push("deprecated");
  return flags;
};

/**
 * The command that implements a method of an object. Usually
 * `<object>_<method>`, but some differ (userstatus "find" is user_status,
 * certreq "request" is cert_request), so the object class and method name
 * of command_find decide.
 */
export const commandOfMethod = (
  objectName: string,
  method: string,
  commands: ApiCommandSummary[]
): string | undefined => {
  const exact = commands.find(
    (c) => c.object === objectName && c.method === method
  );
  if (exact) return exact.name;
  const byName = `${objectName}_${method}`;
  return commands.some((c) => c.name === byName) ? byName : undefined;
};

/** Commands of an object that take the given param. */
export const commandsUsingParam = (
  objectName: string,
  paramName: string,
  commands: ApiCommandSummary[]
): string[] =>
  commands
    .filter((c) => c.object === objectName && c.params.includes(paramName))
    .map((c) => c.name)
    .sort();

/** Commands of a help topic. */
export const commandsOfTopic = (
  topic: string,
  commands: ApiCommandSummary[]
): ApiCommandSummary[] =>
  commands
    .filter((c) => c.topic === topic)
    .sort((a, b) => a.name.localeCompare(b.name));

/** URL of an item of the browser. */
export const apiBrowserPath = (
  type?: ApiItemType,
  name?: string,
  param?: string
) =>
  "/" +
  [API_BROWSER_PATH, type, name, param]
    .filter((segment) => segment !== undefined && segment !== "")
    .map((segment, index) =>
      index === 0 ? segment : encodeURIComponent(segment as string)
    )
    .join("/");

export const objectParamPath = (objectName: string, paramName: string) =>
  apiBrowserPath("param", objectName, paramName);

/** What the URL /api-browser/:type?/:name?/:param? asks for. */
export type ApiBrowserRoute =
  | { kind: "overview" }
  | { kind: "redirect"; to: string }
  | { kind: "item"; type: "command" | "object" | "topic"; name: string }
  | { kind: "item"; type: "param"; name: string; object: string };

const ITEM_TYPES: ApiItemType[] = ["command", "object", "param", "topic"];

export const isItemType = (value: string | undefined): value is ApiItemType =>
  ITEM_TYPES.includes(value as ApiItemType);

/**
 * Resolves the route parameters like the legacy facet: no type is the
 * overview, a type without name shows its default item, an unknown type
 * goes back to the overview.
 */
export const parseApiBrowserRoute = (params: {
  type?: string;
  name?: string;
  param?: string;
}): ApiBrowserRoute => {
  const { type, name, param } = params;
  if (!type) return { kind: "overview" };
  if (!isItemType(type)) return { kind: "redirect", to: apiBrowserPath() };
  if (type === "param") {
    if (!name) {
      return {
        kind: "redirect",
        to: apiBrowserPath("object", DEFAULT_ITEMS.object),
      };
    }
    if (!param) return { kind: "redirect", to: apiBrowserPath("object", name) };
    return { kind: "item", type, name: param, object: name };
  }
  if (!name) {
    return { kind: "redirect", to: apiBrowserPath(type, DEFAULT_ITEMS[type]) };
  }
  if (param) return { kind: "redirect", to: apiBrowserPath(type, name) };
  return { kind: "item", type, name };
};
