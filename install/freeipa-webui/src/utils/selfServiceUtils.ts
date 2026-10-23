/**
 * Helpers of the self-service pages (own user page, users search, AD user
 * and host/service profiles).
 */

/** First value of an IPA attribute ("" if absent). */
export const firstValue = (value: unknown): string => {
  if (Array.isArray(value)) return value.length > 0 ? String(value[0]) : "";
  if (value === undefined || value === null) return "";
  return String(value);
};

/** All values of an IPA attribute as strings. */
export const allValues = (value: unknown): string[] => {
  if (Array.isArray(value)) return value.map((v) => String(v));
  if (value === undefined || value === null || value === "") return [];
  return [String(value)];
};

/**
 * Whether the logged-in identity may write an attribute, from the
 * `attributelevelrights` of `<object>_show --rights` (legacy `field.js`
 * ACL handling: "w" in the rights of the attribute).
 */
export const canWrite = (
  rights: Record<string, string> | undefined,
  attribute: string
): boolean => {
  if (!rights) return false;
  const value = rights[attribute.toLowerCase()];
  return typeof value === "string" && value.includes("w");
};

// ---------------------------------------------------------------------------
// Users search
// ---------------------------------------------------------------------------

/** Row of the self-service users search (legacy user search columns). */
export interface SelfServiceUserRow {
  uid: string;
  givenname: string;
  sn: string;
  /** Account disabled (nsaccountlock). */
  disabled: boolean;
  uidnumber: string;
  mail: string;
  telephonenumber: string;
  title: string;
}

const isTrue = (value: unknown): boolean => {
  const first = Array.isArray(value) ? value[0] : value;
  if (typeof first === "boolean") return first;
  return typeof first === "string" && first.toUpperCase() === "TRUE";
};

export const apiToSelfServiceUserRow = (
  entry: Record<string, unknown>
): SelfServiceUserRow => ({
  uid: firstValue(entry.uid),
  givenname: firstValue(entry.givenname),
  sn: firstValue(entry.sn),
  disabled: isTrue(entry.nsaccountlock),
  uidnumber: firstValue(entry.uidnumber),
  mail: allValues(entry.mail).join(", "),
  telephonenumber: allValues(entry.telephonenumber).join(", "),
  title: firstValue(entry.title),
});

// ---------------------------------------------------------------------------
// Memberships ("Is a member of", read-only in self-service)
// ---------------------------------------------------------------------------

/**
 * Membership relations of a user shown in self-service (legacy user.js
 * association facets made read-only by `association_facet_ss_pre_op`).
 * The names are the IPA objects (`memberof_<relation>`); they also are the
 * route segments `/active-users/<uid>/memberof_<relation>`.
 */
export const MEMBERSHIP_RELATIONS = [
  "group",
  "netgroup",
  "role",
  "hbacrule",
  "sudorule",
] as const;
export type MembershipRelation = (typeof MEMBERSHIP_RELATIONS)[number];

export interface Memberships {
  direct: string[];
  indirect: string[];
}

export type UserMemberships = Record<MembershipRelation, Memberships>;

const sorted = (values: string[]) =>
  [...values].sort((a, b) => a.localeCompare(b));

export const membershipsOf = (
  entry: Record<string, unknown> | undefined
): UserMemberships => {
  const result = {} as UserMemberships;
  for (const relation of MEMBERSHIP_RELATIONS) {
    result[relation] = {
      direct: sorted(allValues(entry?.[`memberof_${relation}`])),
      indirect: sorted(allValues(entry?.[`memberofindirect_${relation}`])),
    };
  }
  return result;
};

/** Tab of the member-of view from the route (`memberof` prop). */
export const membershipTabOf = (
  memberof: string | undefined
): MembershipRelation | "subid" => {
  if (memberof === "subid") return "subid";
  return (MEMBERSHIP_RELATIONS as readonly string[]).includes(memberof ?? "")
    ? (memberof as MembershipRelation)
    : "group";
};

export interface SelfServiceSubid {
  ipauniqueid: string;
  ipasubuidnumber: string;
  ipasubuidcount: string;
  ipasubgidnumber: string;
  ipasubgidcount: string;
}

export const apiToSubid = (
  entry: Record<string, unknown>
): SelfServiceSubid => ({
  ipauniqueid: firstValue(entry.ipauniqueid),
  ipasubuidnumber: firstValue(entry.ipasubuidnumber),
  ipasubuidcount: firstValue(entry.ipasubuidcount),
  ipasubgidnumber: firstValue(entry.ipasubgidnumber),
  ipasubgidcount: firstValue(entry.ipasubgidcount),
});

// ---------------------------------------------------------------------------
// Host / service profile
// ---------------------------------------------------------------------------

export interface PrincipalProfileEntry {
  values: Record<string, unknown>;
  rights: Record<string, string>;
}

export const apiToPrincipalProfile = (
  entry: Record<string, unknown>
): PrincipalProfileEntry => ({
  values: entry,
  rights: (entry.attributelevelrights as Record<string, string>) ?? {},
});

/** Attributes of the host and service profiles, in display order. */
export const HOST_PROFILE_ATTRIBUTES = [
  "fqdn",
  "krbprincipalname",
  "description",
  "l",
  "nshostlocation",
  "nshardwareplatform",
  "nsosversion",
  "managedby_host",
  "has_keytab",
  "has_password",
] as const;

export const SERVICE_PROFILE_ATTRIBUTES = [
  "krbcanonicalname",
  "krbprincipalname",
  "managedby_host",
  "has_keytab",
] as const;

export type PrincipalProfileAttribute =
  | (typeof HOST_PROFILE_ATTRIBUTES)[number]
  | (typeof SERVICE_PROFILE_ATTRIBUTES)[number];

/**
 * Attributes a host or service may change on its own entry. The default
 * ACI "Hosts can modify their own certs and keytabs"
 * (install/share/default-aci.ldif) allows description, l, nshostlocation,
 * nshardwareplatform and nsosversion; services have none of them in the
 * profile. Whether a field is writable is still decided per entry by the
 * attributelevelrights.
 */
export const EDITABLE_PRINCIPAL_ATTRIBUTES = [
  "description",
  "l",
  "nshostlocation",
  "nshardwareplatform",
  "nsosversion",
] as const;

/** Number of certificates of an entry (`usercertificate`). */
export const certificateCount = (entry: Record<string, unknown>): number =>
  allValues(entry.usercertificate ?? entry["usercertificate;binary"]).length;

// ---------------------------------------------------------------------------
// Own user page
// ---------------------------------------------------------------------------

/**
 * Whether the user `uid` shown on a self-service page is the logged-in user
 * (legacy `self_service_other_user_evaluator`: actions of other users are
 * not available in self-service).
 */
export const isOwnUser = (
  identity: { kind: string; pkey: string } | null | undefined,
  uid: string
) => !!identity && identity.kind === "user" && identity.pkey === uid;

/** Password policy / ticket policy data that the user may read. */
export const hasPolicyData = (data: Record<string, unknown> | undefined) =>
  !!data &&
  Object.entries(data).some(
    ([key, value]) =>
      key !== "attributelevelrights" &&
      value !== undefined &&
      value !== null &&
      value !== "" &&
      !(Array.isArray(value) && value.length === 0)
  );

// ---------------------------------------------------------------------------
// Password expiration notice
// ---------------------------------------------------------------------------

const DAY_MS = 86400000;

/** IPA generalized time ("20261023101559Z") or a Date as Date. */
const toDate = (value: unknown): Date | undefined => {
  const first = Array.isArray(value) ? value[0] : value;
  if (first instanceof Date) {
    return isNaN(first.getTime()) ? undefined : first;
  }
  const text =
    first !== null && typeof first === "object" && "__datetime__" in first
      ? String((first as { __datetime__: unknown }).__datetime__)
      : typeof first === "string"
        ? first
        : "";
  const match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
  if (!match) return undefined;
  const [, y, mo, d, h, mi, s] = match.map(Number);
  return new Date(Date.UTC(y, mo - 1, d, h, mi, s));
};

/**
 * Whole days until the password expires (legacy
 * IPA.update_password_expiration: floor((expiration - now) / 1 day));
 * undefined when the password does not expire.
 */
export const passwordExpiresInDays = (
  expiration: unknown,
  now: Date = new Date()
): number | undefined => {
  const date = toDate(expiration);
  if (!date) return undefined;
  return Math.floor((date.getTime() - now.getTime()) / DAY_MS);
};

/**
 * Whether the legacy header notice "Your password expires in N days" is
 * shown: the password expires within `ipapwdexpadvnotify` days (config,
 * "Password Expiration Notification (days)").
 */
export const isPasswordExpiryDue = (
  days: number | undefined,
  notifyDays: unknown
): days is number => {
  if (days === undefined) return false;
  const limit = Number(firstValue(notifyDays) || "0");
  return Number.isFinite(limit) && days <= limit;
};
