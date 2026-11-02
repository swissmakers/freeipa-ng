/**
 * Logged-in identity and UI profile (admin / self-service / AD self-service),
 * equivalent to the legacy Application_controller.js:181-275 and
 * navigation/menu_spec.js:344-386.
 *
 * `whoami` (ipaserver/plugins/whoami.py) returns
 *   user:            { object: "user", command: "user_show/1", arguments: ["admin"] }
 *   AD user:         { object: "idoverrideuser", command: "idoverrideuser_show/1",
 *                      arguments: ["default trust view", "user@ad.example"] }
 *   host:            { object: "host", arguments: ["client.example.com"] }
 *   service:         { object: "service", arguments: ["HTTP/web.example.com@REALM"] }
 */

export type UiProfile = "admin" | "self-service" | "ad-self-service";

export type IdentityKind = "user" | "aduser" | "host" | "service" | "other";

export interface WhoamiInfo {
  has_management_role?: boolean;
  object: string;
  command: string;
  arguments: string[];
}

export interface LoggedInIdentity {
  kind: IdentityKind;
  /** IPA object of the identity ("user", "idoverrideuser", "host", ...). */
  object: string;
  /** Primary key: uid, AD user name, host FQDN or service principal. */
  pkey: string;
  /** ID view of an AD user override ("default trust view"). */
  idView?: string;
  /** Name shown in the masthead. */
  displayName: string;
  isAdmin: boolean;
  /**
   * `krbpasswordexpiration` of an IPA user (generalized time,
   * "20261101120000Z"), for the "password expires" notice of the masthead.
   */
  passwordExpiration?: string;
}

const asStringArray = (value: unknown): string[] => {
  if (Array.isArray(value)) {
    return value.filter((v) => typeof v === "string") as string[];
  }
  if (typeof value === "string") return [value];
  return [];
};

/** Normalize the `whoami` result. Returns null if it is unusable. */
export const parseWhoami = (raw: unknown): WhoamiInfo | null => {
  if (raw === null || typeof raw !== "object") return null;
  const value = raw as Record<string, unknown>;
  const object = typeof value.object === "string" ? value.object : "";
  const args = asStringArray(value.arguments);
  if (object === "" || args.length === 0) return null;
  const command =
    typeof value.command === "string" && value.command !== ""
      ? value.command
      : `${object}_show/1`;
  return {
    object,
    command,
    arguments: args,
    ...(typeof value.has_management_role === "boolean"
      ? { has_management_role: value.has_management_role }
      : {}),
  };
};

/** JSON-RPC method that shows the identity ("user_show"). */
export const whoamiShowMethod = (whoami: WhoamiInfo) =>
  whoami.command.replace(/\/\d+$/, "") || `${whoami.object}_show`;

export const identityKind = (object: string): IdentityKind => {
  switch (object) {
    case "user":
      return "user";
    case "idoverrideuser":
      return "aduser";
    case "host":
      return "host";
    case "service":
      return "service";
    default:
      return "other";
  }
};

const firstOf = (entry: Record<string, unknown>, attr: string) => {
  const values = asStringArray(entry[attr]);
  return values.length > 0 ? values[0] : undefined;
};

/**
 * Administrators or identities with confirmed delegated privileges.
 */
export const isAdminEntry = (entry: Record<string, unknown> | undefined) => {
  if (!entry) return false;
  const groups = [
    ...asStringArray(entry.memberof_group),
    ...asStringArray(entry.memberofindirect_group),
  ];
  if (groups.includes("admins")) return true;
  // A role without privileges is not a management role. This value is
  // supplied by whoami (or role_show on older servers), never inferred
  // from custom groups.
  return entry.has_management_role === true;
};

/** Legacy order: cn, displayname, gecos, krbprincipalname, ipaoriginaluid. */
export const displayNameOf = (
  entry: Record<string, unknown> | undefined,
  fallback: string
) => {
  if (!entry) return fallback;
  return (
    firstOf(entry, "cn") ??
    firstOf(entry, "displayname") ??
    firstOf(entry, "gecos") ??
    firstOf(entry, "krbprincipalname") ??
    firstOf(entry, "ipaoriginaluid") ??
    firstOf(entry, "fqdn") ??
    fallback
  );
};

/** First `krbpasswordexpiration` value ({"__datetime__": ...} or a string). */
const passwordExpirationOf = (
  entry: Record<string, unknown> | undefined
): string | undefined => {
  const raw = entry?.krbpasswordexpiration;
  const first = Array.isArray(raw) ? raw[0] : raw;
  if (typeof first === "string") return first;
  if (first !== null && typeof first === "object" && "__datetime__" in first) {
    return String((first as { __datetime__: unknown }).__datetime__);
  }
  return undefined;
};

export const buildIdentity = (
  whoami: WhoamiInfo,
  entry: Record<string, unknown> | undefined
): LoggedInIdentity => {
  const kind = identityKind(whoami.object);
  const pkey = whoami.arguments[whoami.arguments.length - 1];
  return {
    kind,
    object: whoami.object,
    pkey,
    idView: kind === "aduser" ? whoami.arguments[0] : undefined,
    displayName: displayNameOf(entry, pkey),
    isAdmin: whoami.has_management_role === true || isAdminEntry(entry),
    passwordExpiration:
      kind === "user" ? passwordExpirationOf(entry) : undefined,
  };
};

export const profileOf = (identity: LoggedInIdentity | null): UiProfile => {
  if (!identity) return "admin";
  if (identity.isAdmin) return "admin";
  return identity.kind === "aduser" ? "ad-self-service" : "self-service";
};

/**
 * Route of the identity's own details page ("Profile" in the user menu and
 * landing page of the self-service profiles). IPA users get their user page;
 * every other identity (AD user, host, service) the generic "/profile" page
 * of the self-service area, which is reachable in every profile.
 */
export const profilePathOf = (identity: LoggedInIdentity | null) => {
  if (identity && identity.kind === "user") {
    return `/active-users/${encodeURIComponent(identity.pkey)}`;
  }
  return "/profile";
};
