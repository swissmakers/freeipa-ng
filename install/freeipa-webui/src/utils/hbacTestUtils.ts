/**
 * HBAC test wizard (legacy hbactest.js): steps, request and result helpers.
 *
 * The wizard collects a user, a target host and a service (each one either
 * picked from a list or typed as an "external" name), optionally a set of
 * HBAC rules plus the include enabled / disabled flags, and runs the
 * `hbactest` command:
 *
 *   hbactest(user, targethost, service; rules*, enabled?, disabled?,
 *            nodetail?, sizelimit?)
 *
 * Output: `value` (access granted), `matched`, `notmatched`, `error`
 * (non-existent or invalid rules), `warning`, `summary`, `messages`.
 */

/** Steps that select one value (legacy test_select_facet). */
export const HBAC_TEST_SELECT_STEPS = [
  "user",
  "targethost",
  "service",
] as const;
export type HbacTestSelectStep = (typeof HBAC_TEST_SELECT_STEPS)[number];

/** All steps in wizard order (legacy facets user ... run_test). */
export const HBAC_TEST_STEPS = [
  "user",
  "targethost",
  "service",
  "rules",
  "run",
] as const;
export type HbacTestStep = (typeof HBAC_TEST_STEPS)[number];

/** Steps with a searchable list. */
export type HbacTestListStep = HbacTestSelectStep | "rules";

/** URL segment of each step: /hbac-test/<segment>. */
export const HBAC_TEST_STEP_PATHS: Record<HbacTestStep, string> = {
  user: "user",
  targethost: "target-host",
  service: "service",
  rules: "rules",
  run: "run-test",
};

/** Step of an URL segment; `undefined` (no segment) is the first step. */
export const stepOfPath = (segment?: string): HbacTestStep | undefined => {
  if (segment === undefined || segment === "") return "user";
  return HBAC_TEST_STEPS.find((step) => HBAC_TEST_STEP_PATHS[step] === segment);
};

/** IPA objects listed by the steps. */
export type HbacTestObject = "user" | "host" | "hbacsvc" | "hbacrule";

export const HBAC_TEST_STEP_OBJECT: Record<HbacTestListStep, HbacTestObject> = {
  user: "user",
  targethost: "host",
  service: "hbacsvc",
  rules: "hbacrule",
};

/** Primary key attribute of each object. */
export const HBAC_TEST_PKEY: Record<HbacTestObject, string> = {
  user: "uid",
  host: "fqdn",
  hbacsvc: "cn",
  hbacrule: "cn",
};

/** Detail page of an object in this UI (link of the primary key column). */
export const HBAC_TEST_OBJECT_PATH: Record<HbacTestObject, string> = {
  user: "/active-users/",
  host: "/hosts/",
  hbacsvc: "/hbac-services/",
  hbacrule: "/hbac-rules/",
};

export const detailPathOf = (object: HbacTestObject, pkey: string) =>
  HBAC_TEST_OBJECT_PATH[object] + encodeURIComponent(pkey);

export type IpaEntry = Record<string, unknown>;

/** Value chosen in a select step. */
export interface HbacTestSelection {
  /** Primary key picked in the list. */
  value?: string;
  /** "Specify external ..." is chosen instead of a list entry. */
  isExternal: boolean;
  /** Name typed for the external choice. */
  externalValue: string;
}

export const emptySelection = (): HbacTestSelection => ({
  isExternal: false,
  externalValue: "",
});

/** The name sent to the server, or undefined when nothing valid is chosen. */
export const selectedValueOf = (
  selection: HbacTestSelection
): string | undefined => {
  if (selection.isExternal) {
    const value = selection.externalValue.trim();
    return value === "" ? undefined : value;
  }
  return selection.value;
};

/** What the run step sends. */
export interface HbacTestRequest {
  user: string;
  targethost: string;
  service: string;
  /** Explicit rules; empty = decided by the include flags. */
  rules: string[];
  enabled: boolean;
  disabled: boolean;
  /** Which of user/targethost/service were typed as external names. */
  external: HbacTestSelectStep[];
}

export type HbacTestSelections = Record<HbacTestSelectStep, HbacTestSelection>;

/** Select steps without a valid value (legacy validation dialog). */
export const missingSteps = (
  selections: HbacTestSelections
): HbacTestSelectStep[] =>
  HBAC_TEST_SELECT_STEPS.filter(
    (step) => selectedValueOf(selections[step]) === undefined
  );

/** The request of the current selections, or undefined if a value is missing. */
export const buildHbacTestRequest = (
  selections: HbacTestSelections,
  rules: string[],
  enabled: boolean,
  disabled: boolean
): HbacTestRequest | undefined => {
  const user = selectedValueOf(selections.user);
  const targethost = selectedValueOf(selections.targethost);
  const service = selectedValueOf(selections.service);
  if (user === undefined || targethost === undefined || service === undefined)
    return undefined;
  return {
    user,
    targethost,
    service,
    rules: [...rules],
    enabled,
    disabled,
    external: HBAC_TEST_SELECT_STEPS.filter(
      (step) => selections[step].isExternal
    ),
  };
};

/**
 * Options of the `hbactest` command. Like the legacy UI, flags are only
 * sent when set. `sizelimit: 0` makes the server evaluate all rules when no
 * rule is selected (without it only the configured search size limit of
 * rules would be tested).
 */
export const hbacTestOptions = (
  request: HbacTestRequest
): Record<string, unknown> => {
  const options: Record<string, unknown> = {
    user: request.user,
    targethost: request.targethost,
    service: request.service,
    sizelimit: 0,
  };
  if (request.rules.length > 0) options.rules = request.rules;
  if (request.enabled) options.enabled = true;
  if (request.disabled) options.disabled = true;
  return options;
};

/** Which rules the server evaluates (shown on the run step). */
export type HbacTestRulesScope = "selected" | "enabled" | "disabled" | "all";

export const rulesScopeOf = (
  rules: string[],
  enabled: boolean,
  disabled: boolean
): HbacTestRulesScope => {
  // Explicit rules: the server tests exactly these (flags have no effect)
  if (rules.length > 0) return "selected";
  if (disabled && enabled) return "all";
  if (disabled) return "disabled";
  return "enabled";
};

/** Parsed output of `hbactest`. */
export interface HbacTestResult {
  /** Access granted. */
  value: boolean;
  summary: string;
  matched: string[];
  notmatched: string[];
  /** Non-existent or invalid rules. */
  error: string[];
  warning: string[];
  /** Server messages except the API version notice. */
  messages: string[];
}

const toStringList = (value: unknown): string[] =>
  Array.isArray(value)
    ? value.filter((v) => v !== null && v !== undefined).map((v) => String(v))
    : [];

/** IPA message codes that are not shown to the user. */
const HIDDEN_MESSAGE_CODES = new Set([13001 /* VersionMissing */]);

export const parseHbacTestResult = (raw: unknown): HbacTestResult => {
  const result = (raw ?? {}) as Record<string, unknown>;
  const messages = Array.isArray(result.messages)
    ? (result.messages as { code?: number; message?: string }[])
        .filter(
          (message) =>
            typeof message?.message === "string" &&
            !HIDDEN_MESSAGE_CODES.has(Number(message.code))
        )
        .map((message) => message.message as string)
    : [];
  return {
    value: result.value === true,
    summary: typeof result.summary === "string" ? result.summary : "",
    matched: toStringList(result.matched),
    notmatched: toStringList(result.notmatched),
    error: toStringList(result.error),
    warning: toStringList(result.warning),
    messages,
  };
};

export interface HbacTestResultRow {
  name: string;
  matched: boolean;
}

/**
 * Rows of the result table: matched rules first, then the unmatched ones
 * (legacy run facet), filtered by the "Matched" / "Unmatched" checkboxes.
 */
export const hbacTestResultRows = (
  result: HbacTestResult,
  showMatched: boolean,
  showUnmatched: boolean
): HbacTestResultRow[] => [
  ...(showMatched
    ? result.matched.map((name) => ({ name, matched: true }))
    : []),
  ...(showUnmatched
    ? result.notmatched.map((name) => ({ name, matched: false }))
    : []),
];

/** IPA boolean as returned by the API: true, [true], "TRUE", ["TRUE"]. */
export const isTrueValue = (value: unknown): boolean => {
  const first = Array.isArray(value) ? value[0] : value;
  if (typeof first === "boolean") return first;
  if (typeof first === "string") return first.toUpperCase() === "TRUE";
  return false;
};

/** First value of an attribute as string ("" when missing). */
export const firstString = (entry: IpaEntry | undefined, attr: string) => {
  const value = entry?.[attr];
  const first = Array.isArray(value) ? value[0] : value;
  return first === undefined || first === null ? "" : String(first);
};

/** All values of an attribute as strings. */
export const stringList = (entry: IpaEntry | undefined, attr: string) => {
  const value = entry?.[attr];
  return toStringList(Array.isArray(value) ? value : [value]);
};

/** Category "all" of an HBAC rule (usercategory, hostcategory, ...). */
export const isCategoryAll = (entry: IpaEntry | undefined, attr: string) =>
  firstString(entry, attr).toLowerCase() === "all";

/** Page of a list (1-based page number). */
export const pageOf = <T>(items: T[], page: number, perPage: number): T[] =>
  items.slice((page - 1) * perPage, page * perPage);

/** Last valid page number of a list (at least 1). */
export const lastPageOf = (count: number, perPage: number) =>
  Math.max(1, Math.ceil(count / Math.max(1, perPage)));
