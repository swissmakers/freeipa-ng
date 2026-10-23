/**
 * Helpers of the "misc-config" area: realm domains, passkey configuration
 * and passkey mappings, managed permission attributes, service delegation
 * rules and targets (RBCD).
 */

/** First value of an IPA attribute (`["a"]` -> "a", `"a"` -> "a"). */
export const firstValue = (value: unknown): string => {
  if (Array.isArray(value)) {
    return value.length > 0 ? String(value[0]) : "";
  }
  if (value === undefined || value === null) return "";
  return String(value);
};

/** All values of a (possibly single valued) IPA attribute as strings. */
export const stringList = (value: unknown): string[] => {
  if (Array.isArray(value)) return value.map((v) => String(v));
  if (value === undefined || value === null || value === "") return [];
  return [String(value)];
};

/** IPA booleans come as `[true]`, `true`, `["TRUE"]` or `"TRUE"`. */
export const isTrue = (value: unknown): boolean => {
  const v = Array.isArray(value) ? value[0] : value;
  if (typeof v === "boolean") return v;
  return typeof v === "string" && v.toUpperCase() === "TRUE";
};

/** `attributelevelrights` of an entry shown with `rights: true`. */
export type AttributeRights = Record<string, string>;

/**
 * Whether an attribute can be written, like the legacy `w_if_no_aci`
 * evaluation: the attribute right, or the object class right when the
 * attribute has none. Without rights information assume writable (the
 * server checks anyway).
 */
export const canWrite = (
  rights: AttributeRights | undefined,
  attribute: string
): boolean => {
  if (!rights) return true;
  const own = rights[attribute];
  if (typeof own === "string") return own.includes("w");
  const oc = rights["objectclass"];
  return typeof oc === "string" ? oc.includes("w") : false;
};

/** Informational messages of a command result (VersionMissing excluded). */
export interface RpcMessage {
  type: string;
  name: string;
  message: string;
}

export const messagesOf = (result: unknown): RpcMessage[] => {
  const messages = (result as { messages?: unknown })?.messages;
  if (!Array.isArray(messages)) return [];
  return messages
    .filter(
      (m): m is RpcMessage =>
        typeof m === "object" &&
        m !== null &&
        typeof (m as RpcMessage).message === "string"
    )
    .filter((m) => m.name !== "VersionMissing");
};

// ---------------------------------------------------------------- domains

const LABEL = /^(?!-)[a-z0-9_-]{1,63}(?<!-)$/i;

/**
 * Syntax check of a DNS domain name (the server additionally checks the
 * DNS records unless the update is forced). A trailing dot is allowed.
 */
export const isValidDomainName = (value: string): boolean => {
  const name = value.trim().replace(/\.$/, "");
  if (name === "" || name.length > 253) return false;
  return name.split(".").every((label) => LABEL.test(label));
};

/** Normalized list of realm domains to send: trimmed, no empty values. */
export const normalizeDomains = (domains: string[]): string[] =>
  domains.map((d) => d.trim()).filter((d) => d !== "");

/** Indexes of values that are invalid or duplicates of an earlier value. */
export const invalidDomainIndexes = (domains: string[]): number[] => {
  const seen = new Map<string, number>();
  const invalid: number[] = [];
  domains.forEach((raw, idx) => {
    const value = raw.trim().toLowerCase().replace(/\.$/, "");
    if (value === "") return;
    if (!isValidDomainName(value)) {
      invalid.push(idx);
      return;
    }
    if (seen.has(value)) {
      invalid.push(idx);
    } else {
      seen.set(value, idx);
    }
  });
  return invalid;
};

// --------------------------------------------------------------- passkeys

export interface ParsedPasskey {
  /** Credential ID (base64). */
  id: string;
  /** A user ID is stored: discoverable credential (resident key). */
  discoverable: boolean;
}

const PASSKEY_PATTERN = /^passkey:([^,]*),([^,]*),?(.*)$/;

/**
 * Parse a passkey mapping `passkey:<credential id>,<public key>[,<user id>]`
 * (legacy `IPA.passkey_parse_id`). Returns undefined for other values.
 */
export const parsePasskey = (mapping: string): ParsedPasskey | undefined => {
  const match = PASSKEY_PATTERN.exec(mapping.trim());
  if (!match) return undefined;
  return { id: match[1], discoverable: match[3] !== "" };
};

const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

/**
 * Client-side syntax check of a passkey mapping (the server validates the
 * public key itself): prefix, base64 credential id, base64 key, optional
 * base64 user id.
 */
export const isValidPasskeyMapping = (value: string): boolean => {
  const match = PASSKEY_PATTERN.exec(value.trim());
  if (!match) return false;
  const [, id, key, userId] = match;
  if (!BASE64.test(id) || !BASE64.test(key)) return false;
  return userId === "" || BASE64.test(userId);
};

// ----------------------------------------------------- managed permissions

export interface PermissionKind {
  /** `ipapermissiontype` contains MANAGED (attributes come from IPA). */
  managed: boolean;
  /** SYSTEM only (no V2): legacy read-only system permission. */
  system: boolean;
}

/** Legacy `aci.permission_managed_policy`. */
export const permissionKindOf = (permissionType: unknown): PermissionKind => {
  const types = stringList(permissionType).map((t) => t.toUpperCase());
  return {
    managed: types.includes("MANAGED"),
    system: types.length === 1 && types[0] === "SYSTEM",
  };
};

// ---------------------------------------------------- service delegation

export type ServiceDelegationKind = "rule" | "target";

export interface ServiceDelegation {
  cn: string;
  /** `memberprincipal`: principals of the rule/target. */
  memberPrincipals: string[];
  /** Rules only: `ipaallowedtarget_servicedelegationtarget`. */
  targets: string[];
}

export const apiToServiceDelegation = (
  entry: Record<string, unknown>
): ServiceDelegation => ({
  cn: firstValue(entry.cn),
  memberPrincipals: stringList(entry.memberprincipal),
  targets: stringList(entry.ipaallowedtarget_servicedelegationtarget),
});

/** Entries the server refuses to delete (ipaserver/plugins/servicedelegation.py). */
export const PROTECTED_SERVICE_DELEGATIONS: Record<
  ServiceDelegationKind,
  string[]
> = {
  rule: ["ipa-http-delegation"],
  target: ["ipa-cifs-delegation-targets", "ipa-ldap-delegation-targets"],
};

export const isProtectedServiceDelegation = (
  kind: ServiceDelegationKind,
  cn: string
): boolean => PROTECTED_SERVICE_DELEGATIONS[kind].includes(cn);

/** Path of the list page of a kind (also the menu path). */
export const serviceDelegationPath = (kind: ServiceDelegationKind): string =>
  kind === "rule" ? "service-delegation-rules" : "service-delegation-targets";

export interface FailedMember {
  name: string;
  reason: string;
}

/**
 * Failed members of an `*_add_member` / `*_remove_member` / `*_add_target`
 * result: `{failed: {<attr>: {<type>: [[name, reason], ...]}}}`.
 */
export const failedMembersOf = (result: unknown): FailedMember[] => {
  const failed = (result as { failed?: unknown })?.failed;
  if (!failed || typeof failed !== "object") return [];
  const out: FailedMember[] = [];
  for (const byType of Object.values(failed as Record<string, unknown>)) {
    if (!byType || typeof byType !== "object") continue;
    for (const entries of Object.values(byType as Record<string, unknown>)) {
      if (!Array.isArray(entries)) continue;
      for (const entry of entries) {
        if (Array.isArray(entry)) {
          out.push({ name: String(entry[0]), reason: String(entry[1] ?? "") });
        } else if (typeof entry === "string") {
          out.push({ name: entry, reason: "" });
        }
      }
    }
  }
  return out;
};
