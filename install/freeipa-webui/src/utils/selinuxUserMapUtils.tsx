import { SELinuxUserMap } from "./datatypes/globalDataTypes";
import { convertApiObj } from "src/utils/ipaObjectUtils";

const simpleValues = new Set([
  "cn",
  "ipaselinuxuser",
  "seealso",
  "usercategory",
  "hostcategory",
  "description",
  "ipaenabledflag",
  "memberuser_user",
  "memberuser_group",
  "memberhost_host",
  "memberhost_hostgroup",
  "dn",
]);
const dateValues = new Set<string>([]);

export const apiToSelinuxUserMap = (
  apiRecord: Record<string, unknown>
): SELinuxUserMap => {
  const converted = convertApiObj(
    apiRecord,
    simpleValues,
    dateValues
  ) as Partial<SELinuxUserMap>;
  return partialSelinuxUserMapToSelinuxUserMap(converted);
};

export const partialSelinuxUserMapToSelinuxUserMap = (
  partial: Partial<SELinuxUserMap>
): SELinuxUserMap => {
  return { ...createEmptySelinuxUserMap(), ...partial };
};

export const createEmptySelinuxUserMap = (): SELinuxUserMap => {
  return {
    cn: "",
    ipaselinuxuser: "",
    seealso: "",
    usercategory: "",
    hostcategory: "",
    description: "",
    ipaenabledflag: true,
    memberuser_user: "",
    memberuser_group: "",
    memberhost_host: "",
    memberhost_hostgroup: "",
    memberuser: [],
    memberhost: [],
    dn: "",
  };
};

export const asRecord = (
  element: Partial<SELinuxUserMap>,
  onElementChange: (element: Partial<SELinuxUserMap>) => void
) => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const ipaObject = element as Record<string, any>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  function recordOnChange(ipaObject: Record<string, any>) {
    onElementChange(ipaObject as SELinuxUserMap);
  }
  return { ipaObject, recordOnChange };
};

// Details page (legacy selinux.js details facet)

/** Effective rights of the entry (`attributelevelrights`). */
export type SelinuxRights = Record<string, string>;

export type SelinuxMemberType = "user" | "group" | "host" | "hostgroup";

export type SelinuxCategory = "usercategory" | "hostcategory";

/** Editable attributes of the general section and the categories. */
export interface SelinuxUserMapForm {
  description: string;
  ipaselinuxuser: string;
  seealso: string;
  usercategory: string;
  hostcategory: string;
}

export interface SelinuxUserMapDetails extends SelinuxUserMapForm {
  cn: string;
  ipaenabledflag: boolean;
  memberuser_user: string[];
  memberuser_group: string[];
  memberhost_host: string[];
  memberhost_hostgroup: string[];
  rights: SelinuxRights;
}

/** IPA attribute holding the members of each type. */
export const SELINUX_MEMBER_ATTRIBUTE: Record<
  SelinuxMemberType,
  keyof Pick<
    SelinuxUserMapDetails,
    | "memberuser_user"
    | "memberuser_group"
    | "memberhost_host"
    | "memberhost_hostgroup"
  >
> = {
  user: "memberuser_user",
  group: "memberuser_group",
  host: "memberhost_host",
  hostgroup: "memberhost_hostgroup",
};

/** Category attribute that governs a member type. */
export const selinuxCategoryOf = (type: SelinuxMemberType): SelinuxCategory =>
  type === "user" || type === "group" ? "usercategory" : "hostcategory";

/** Rights attribute of a member type (`memberuser` / `memberhost`). */
export const selinuxMemberRight = (type: SelinuxMemberType) =>
  type === "user" || type === "group" ? "memberuser" : "memberhost";

/** Page of a member in the web UI. */
export const selinuxMemberUrl = (type: SelinuxMemberType, name: string) => {
  const base = {
    user: "/active-users/",
    group: "/user-groups/",
    host: "/hosts/",
    hostgroup: "/host-groups/",
  }[type];
  return base + encodeURIComponent(name);
};

const first = (value: unknown): string => {
  if (Array.isArray(value)) {
    return value.length > 0 && value[0] !== null && value[0] !== undefined
      ? String(value[0])
      : "";
  }
  if (value === undefined || value === null) return "";
  return String(value);
};

const list = (value: unknown): string[] =>
  Array.isArray(value)
    ? value.map((v) => String(v))
    : value
      ? [String(value)]
      : [];

/** `ipaenabledflag` is `[true]` (current servers) or `["TRUE"]` (older ones). */
const isEnabledFlag = (value: unknown): boolean => {
  const v = Array.isArray(value) ? value[0] : value;
  if (typeof v === "boolean") return v;
  return String(v).toUpperCase() !== "FALSE";
};

export const apiToSelinuxUserMapDetails = (
  record: Record<string, unknown>
): SelinuxUserMapDetails => ({
  cn: first(record.cn),
  description: first(record.description),
  ipaselinuxuser: first(record.ipaselinuxuser),
  // `seealso` is returned as the HBAC rule name (plain string)
  seealso: first(record.seealso),
  usercategory: first(record.usercategory),
  hostcategory: first(record.hostcategory),
  ipaenabledflag:
    record.ipaenabledflag === undefined
      ? true
      : isEnabledFlag(record.ipaenabledflag),
  memberuser_user: list(record.memberuser_user),
  memberuser_group: list(record.memberuser_group),
  memberhost_host: list(record.memberhost_host),
  memberhost_hostgroup: list(record.memberhost_hostgroup),
  rights:
    record.attributelevelrights &&
    typeof record.attributelevelrights === "object"
      ? (record.attributelevelrights as SelinuxRights)
      : {},
});

export const selinuxFormOf = (
  details: SelinuxUserMapDetails
): SelinuxUserMapForm => ({
  description: details.description,
  ipaselinuxuser: details.ipaselinuxuser,
  seealso: details.seealso,
  usercategory: details.usercategory,
  hostcategory: details.hostcategory,
});

/** Attributes of `form` that differ from `original` (for `selinuxusermap_mod`). */
export const selinuxFormChanges = (
  original: SelinuxUserMapForm,
  form: SelinuxUserMapForm
): Partial<SelinuxUserMapForm> => {
  const changes: Partial<SelinuxUserMapForm> = {};
  for (const key of Object.keys(form) as (keyof SelinuxUserMapForm)[]) {
    if (form[key] !== original[key]) changes[key] = form[key];
  }
  return changes;
};

/** Write access to an attribute (assumed when the server sent no rights). */
export const canWriteSelinux = (
  rights: SelinuxRights,
  attribute: string
): boolean => {
  if (Object.keys(rights).length === 0) return true;
  const value = rights[attribute];
  if (value === undefined) return (rights.objectclass ?? "").includes("w");
  return value.includes("w");
};

/** SELinux user `user:MLS[:MCS]`; the server validates the details. */
export const SELINUX_USER_INVALID_CHARS = /[$%&]/;

/**
 * Members the server did not add/remove, from the `failed` output of
 * `selinuxusermap_add_user/_host` (`{memberuser: {user: [[name, reason]]}}`).
 */
export const selinuxMemberFailures = (
  output: unknown,
  type: SelinuxMemberType
): { name: string; reason: string }[] => {
  const failed = (output as { failed?: Record<string, unknown> } | undefined)
    ?.failed;
  const group = failed?.[selinuxMemberRight(type)] as
    | Record<string, unknown>
    | undefined;
  const entries = group?.[type];
  if (!Array.isArray(entries)) return [];
  return entries.map((entry) =>
    Array.isArray(entry)
      ? { name: String(entry[0]), reason: String(entry[1] ?? "") }
      : { name: String(entry), reason: "" }
  );
};

/** `completed` count of a member command output. */
export const selinuxCompleted = (output: unknown): number => {
  const value = (output as { completed?: unknown } | undefined)?.completed;
  return typeof value === "number" ? value : 0;
};

/**
 * SELinux users the server accepts: the "SELinux user map order" of the IPA
 * configuration (`ipaselinuxusermaporder`, "$"-separated).
 */
export const selinuxUserOrder = (value: unknown): string[] => {
  const raw = Array.isArray(value) ? value[0] : value;
  if (typeof raw !== "string" || raw === "") return [];
  return raw.split("$").filter((user) => user !== "");
};
