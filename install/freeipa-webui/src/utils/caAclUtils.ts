/**
 * CA ACLs (IPA object `caacl`, legacy plugins/caacl.js).
 *
 * A CA ACL allows principals (users / user groups, hosts / host groups,
 * services) to have certificates issued with some profiles by some CAs.
 * Each dimension is either "all" (category attribute set to "all") or a
 * list of members.
 */

/** Category attributes of a CA ACL ("all" or unset). */
export type CaAclCategory =
  | "ipacertprofilecategory"
  | "usercategory"
  | "hostcategory"
  | "servicecategory"
  | "ipacacategory";

export const CAACL_CATEGORIES: CaAclCategory[] = [
  "ipacertprofilecategory",
  "usercategory",
  "hostcategory",
  "servicecategory",
  "ipacacategory",
];

/** Member types; also the option name of caacl_add_* / caacl_remove_*. */
export type CaAclMemberType =
  | "user"
  | "group"
  | "host"
  | "hostgroup"
  | "service"
  | "ca"
  | "certprofile";

/** Member attributes as returned by caacl_show. */
export type CaAclMemberAttribute =
  | "memberuser_user"
  | "memberuser_group"
  | "memberhost_host"
  | "memberhost_hostgroup"
  | "memberservice_service"
  | "ipamemberca_ca"
  | "ipamembercertprofile_certprofile";

export interface CaAcl {
  cn: string;
  description: string;
  ipaenabledflag: boolean;
  ipacertprofilecategory: string;
  usercategory: string;
  hostcategory: string;
  servicecategory: string;
  ipacacategory: string;
  memberuser_user: string[];
  memberuser_group: string[];
  memberhost_host: string[];
  memberhost_hostgroup: string[];
  memberservice_service: string[];
  ipamemberca_ca: string[];
  ipamembercertprofile_certprofile: string[];
  /** `rights: true` of caacl_show: LDAP attribute -> "rscwo" */
  attributelevelrights?: Record<string, string>;
}

/** Fields edited in the settings form and saved with caacl_mod. */
export type CaAclEditableField = "description" | CaAclCategory;

export const CAACL_EDITABLE_FIELDS: CaAclEditableField[] = [
  "description",
  ...CAACL_CATEGORIES,
];

export type CaAclDraft = Record<CaAclEditableField, string>;

export interface MemberTypeConfig {
  /** Attribute of caacl_show holding the members. */
  attribute: CaAclMemberAttribute;
  /** LDAP attribute (rights, `failed` of add/remove). */
  ldapAttribute:
    | "memberuser"
    | "memberhost"
    | "memberservice"
    | "ipamemberca"
    | "ipamembercertprofile";
  category: CaAclCategory;
  addMethod: string;
  removeMethod: string;
  /** Command searching candidates for the adder. */
  findMethod: string;
  /** Primary key attributes of a find result (first present wins). */
  pkeyAttributes: string[];
  /** Route of the member's details page (without the key). */
  route: string;
}

export const MEMBER_TYPES: Record<CaAclMemberType, MemberTypeConfig> = {
  user: {
    attribute: "memberuser_user",
    ldapAttribute: "memberuser",
    category: "usercategory",
    addMethod: "caacl_add_user",
    removeMethod: "caacl_remove_user",
    findMethod: "user_find",
    pkeyAttributes: ["uid"],
    route: "/active-users/",
  },
  group: {
    attribute: "memberuser_group",
    ldapAttribute: "memberuser",
    category: "usercategory",
    addMethod: "caacl_add_user",
    removeMethod: "caacl_remove_user",
    findMethod: "group_find",
    pkeyAttributes: ["cn"],
    route: "/user-groups/",
  },
  host: {
    attribute: "memberhost_host",
    ldapAttribute: "memberhost",
    category: "hostcategory",
    addMethod: "caacl_add_host",
    removeMethod: "caacl_remove_host",
    findMethod: "host_find",
    pkeyAttributes: ["fqdn"],
    route: "/hosts/",
  },
  hostgroup: {
    attribute: "memberhost_hostgroup",
    ldapAttribute: "memberhost",
    category: "hostcategory",
    addMethod: "caacl_add_host",
    removeMethod: "caacl_remove_host",
    findMethod: "hostgroup_find",
    pkeyAttributes: ["cn"],
    route: "/host-groups/",
  },
  service: {
    attribute: "memberservice_service",
    ldapAttribute: "memberservice",
    category: "servicecategory",
    addMethod: "caacl_add_service",
    removeMethod: "caacl_remove_service",
    findMethod: "service_find",
    pkeyAttributes: ["krbcanonicalname", "krbprincipalname"],
    route: "/services/",
  },
  ca: {
    attribute: "ipamemberca_ca",
    ldapAttribute: "ipamemberca",
    category: "ipacacategory",
    addMethod: "caacl_add_ca",
    removeMethod: "caacl_remove_ca",
    findMethod: "ca_find",
    pkeyAttributes: ["cn"],
    route: "/certificate-authorities/",
  },
  certprofile: {
    attribute: "ipamembercertprofile_certprofile",
    ldapAttribute: "ipamembercertprofile",
    category: "ipacertprofilecategory",
    addMethod: "caacl_add_profile",
    removeMethod: "caacl_remove_profile",
    findMethod: "certprofile_find",
    pkeyAttributes: ["cn"],
    route: "/certificate-profiles/",
  },
};

/** Member types governed by a category, in display order. */
export const MEMBER_TYPES_OF_CATEGORY: Record<
  CaAclCategory,
  CaAclMemberType[]
> = {
  ipacertprofilecategory: ["certprofile"],
  usercategory: ["user", "group"],
  hostcategory: ["host", "hostgroup"],
  servicecategory: ["service"],
  ipacacategory: ["ca"],
};

const asArray = (value: unknown): unknown[] => {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
};

/** First value of a (multi-valued) IPA attribute as string. */
export const firstString = (value: unknown): string => {
  const first = asArray(value)[0];
  return first === undefined || first === null ? "" : String(first);
};

/** All values of an IPA attribute as strings. */
export const stringList = (value: unknown): string[] =>
  asArray(value).map((v) => String(v));

/** IPA booleans come as [true], [false], ["TRUE"] or ["FALSE"]. */
export const ipaBoolean = (value: unknown): boolean => {
  const first = asArray(value)[0];
  if (typeof first === "boolean") return first;
  return String(first).toUpperCase() === "TRUE";
};

/** Convert a caacl_show / caacl_find entry. */
export const apiToCaAcl = (entry: Record<string, unknown>): CaAcl => ({
  cn: firstString(entry.cn),
  description: firstString(entry.description),
  ipaenabledflag: ipaBoolean(entry.ipaenabledflag),
  ipacertprofilecategory: firstString(entry.ipacertprofilecategory),
  usercategory: firstString(entry.usercategory),
  hostcategory: firstString(entry.hostcategory),
  servicecategory: firstString(entry.servicecategory),
  ipacacategory: firstString(entry.ipacacategory),
  memberuser_user: stringList(entry.memberuser_user),
  memberuser_group: stringList(entry.memberuser_group),
  memberhost_host: stringList(entry.memberhost_host),
  memberhost_hostgroup: stringList(entry.memberhost_hostgroup),
  memberservice_service: stringList(entry.memberservice_service),
  ipamemberca_ca: stringList(entry.ipamemberca_ca),
  ipamembercertprofile_certprofile: stringList(
    entry.ipamembercertprofile_certprofile
  ),
  attributelevelrights: entry.attributelevelrights as
    | Record<string, string>
    | undefined,
});

export const draftOf = (acl: CaAcl): CaAclDraft => ({
  description: acl.description,
  ipacertprofilecategory: acl.ipacertprofilecategory,
  usercategory: acl.usercategory,
  hostcategory: acl.hostcategory,
  servicecategory: acl.servicecategory,
  ipacacategory: acl.ipacacategory,
});

/** Fields of the draft that differ from the server state. */
export const changedFields = (
  original: CaAclDraft,
  draft: CaAclDraft
): Partial<CaAclDraft> => {
  const changes: Partial<CaAclDraft> = {};
  for (const field of CAACL_EDITABLE_FIELDS) {
    if (draft[field] !== original[field]) {
      changes[field] = draft[field];
    }
  }
  return changes;
};

/**
 * New server data arrived: keep the user's unsaved edits, take the server
 * value for every field the user did not change.
 */
export const mergeDraft = (
  previousOriginal: CaAclDraft | undefined,
  draft: CaAclDraft | undefined,
  newOriginal: CaAclDraft
): CaAclDraft => {
  if (!previousOriginal || !draft) return { ...newOriginal };
  const merged = { ...newOriginal };
  for (const field of CAACL_EDITABLE_FIELDS) {
    if (draft[field] !== previousOriginal[field]) {
      merged[field] = draft[field];
    }
  }
  return merged;
};

/**
 * Members that must be removed before a category can be set to "all"
 * (the server refuses `*category=all` while members exist).
 */
export const membersToClear = (
  acl: CaAcl,
  changes: Partial<CaAclDraft>
): Partial<Record<CaAclMemberType, string[]>> => {
  const result: Partial<Record<CaAclMemberType, string[]>> = {};
  for (const category of CAACL_CATEGORIES) {
    if (changes[category] !== "all") continue;
    for (const type of MEMBER_TYPES_OF_CATEGORY[category]) {
      const members = acl[MEMBER_TYPES[type].attribute];
      if (members.length > 0) result[type] = members;
    }
  }
  return result;
};

export const memberCountOfCategory = (
  acl: CaAcl,
  category: CaAclCategory
): number =>
  MEMBER_TYPES_OF_CATEGORY[category].reduce(
    (sum, type) => sum + acl[MEMBER_TYPES[type].attribute].length,
    0
  );

/**
 * Write permission of an attribute from `attributelevelrights` (legacy
 * behaviour: unknown rights are treated as writable, the server decides).
 */
export const canWrite = (
  rights: Record<string, string> | undefined,
  attribute: string
): boolean => {
  if (!rights) return true;
  const value = rights[attribute];
  if (value === undefined) {
    // like the legacy UI: writable object class -> writable attribute
    const oc = rights.objectclass;
    return oc === undefined || oc.includes("w");
  }
  return value.includes("w");
};

/** Link to the details page of a member. */
export const memberLink = (type: CaAclMemberType, name: string): string => {
  const route = MEMBER_TYPES[type].route;
  if (type === "service") {
    // same encoding as the services list (the principal contains "/")
    return route + encodeURIComponent(encodeURIComponent(name));
  }
  return route + encodeURIComponent(name);
};

/** Primary key of a `<object>_find` result entry. */
export const pkeyOfEntry = (
  type: CaAclMemberType,
  entry: Record<string, unknown>
): string => {
  for (const attribute of MEMBER_TYPES[type].pkeyAttributes) {
    const value = firstString(entry[attribute]);
    if (value !== "") return value;
  }
  return "";
};

export interface MemberFailure {
  name: string;
  reason: string;
}

/**
 * Failed members of a caacl_add_* / caacl_remove_* result:
 * `failed: { memberuser: { user: [["bob", "no such entry"]], group: [] } }`.
 */
export const memberFailures = (result: unknown): MemberFailure[] => {
  const failed = (result as { failed?: unknown } | null | undefined)?.failed;
  if (!failed || typeof failed !== "object") return [];
  const failures: MemberFailure[] = [];
  for (const byType of Object.values(failed as Record<string, unknown>)) {
    if (!byType || typeof byType !== "object") continue;
    for (const entries of Object.values(byType as Record<string, unknown>)) {
      for (const entry of asArray(entries)) {
        if (Array.isArray(entry)) {
          failures.push({
            name: String(entry[0]),
            reason: entry[1] === undefined ? "" : String(entry[1]),
          });
        } else if (entry !== undefined && entry !== null) {
          failures.push({ name: String(entry), reason: "" });
        }
      }
    }
  }
  return failures;
};

/** Name of the CA ACL that IPA refuses to delete (it can only be disabled). */
export const PROTECTED_CAACL = "hosts_services_caIPAserviceCert";

export const isProtectedCaAcl = (cn: string) =>
  cn.toLowerCase() === PROTECTED_CAACL.toLowerCase();
