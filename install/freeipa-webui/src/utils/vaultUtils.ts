/**
 * Vaults (legacy vault.js): data types, API conversions, containers and
 * route paths.
 *
 * A vault lives in a container: the own one of the logged-in identity (no
 * option), a user's (`username`), a service's (`service`) or the shared one
 * (`shared: true`). Every vault command takes the container option.
 */
import type { QualifiedKey } from "src/i18n";
import {
  base64Decode,
  base64Encode,
  bytesAsText,
  VaultCryptoInfo,
} from "./vaultCrypto";

/** The four search pages. */
export type VaultScope = "my" | "user" | "service" | "shared";
export const VAULT_SCOPES: VaultScope[] = ["my", "user", "service", "shared"];

export type VaultType = "standard" | "symmetric" | "asymmetric";
export const VAULT_TYPES: VaultType[] = ["standard", "symmetric", "asymmetric"];

/** Allowed vault names (ipaserver/plugins/vault.py). */
export const VAULT_NAME_PATTERN = /^[a-zA-Z0-9_.-]+$/;

export type VaultContainer =
  | { kind: "own" }
  | { kind: "user"; username: string }
  | { kind: "service"; service: string }
  | { kind: "shared" };

export type MemberKind = "user" | "group" | "service";
export type MemberRelation = "member" | "owner";
export const MEMBER_KINDS: MemberKind[] = ["user", "group", "service"];

export interface Vault {
  cn: string;
  description: string;
  ipavaulttype: VaultType;
  /** ipavaultsalt, base64 ("" if none). */
  ipavaultsalt: string;
  /** ipavaultpublickey as text (PEM), or base64 if it is binary. */
  ipavaultpublickey: string;
  username: string;
  service: string;
  shared: boolean;
  member_user: string[];
  member_group: string[];
  member_service: string[];
  owner_user: string[];
  owner_group: string[];
  owner_service: string[];
  attributelevelrights: Record<string, string>;
  dn: string;
}

export interface VaultContainerEntry {
  cn: string;
  username: string;
  service: string;
  shared: boolean;
  owner_user: string[];
  owner_group: string[];
  owner_service: string[];
  attributelevelrights: Record<string, string>;
  dn: string;
}

/** Bytes for a JSON-RPC Bytes parameter. */
export const ipaBytes = (bytes: Uint8Array) => ({
  __base64__: base64Encode(bytes),
});

/** base64 of a Bytes value of a response ({__base64__}, [..] or string). */
export const bytesValueToBase64 = (value: unknown): string => {
  const v = Array.isArray(value) ? value[0] : value;
  if (v && typeof v === "object" && "__base64__" in v) {
    return String((v as { __base64__: unknown }).__base64__ ?? "");
  }
  return typeof v === "string" ? v : "";
};

/** Bytes of a Bytes value of a response. */
export const bytesValue = (value: unknown): Uint8Array =>
  base64Decode(bytesValueToBase64(value));

const first = (value: unknown): string => {
  const v = Array.isArray(value) ? value[0] : value;
  return v === undefined || v === null ? "" : String(v);
};

const list = (value: unknown): string[] =>
  Array.isArray(value) ? value.map(String) : value ? [String(value)] : [];

const vaultType = (value: unknown): VaultType => {
  const v = first(value);
  return (VAULT_TYPES as string[]).includes(v) ? (v as VaultType) : "symmetric";
};

const publicKeyText = (value: unknown): string => {
  const b64 = bytesValueToBase64(value);
  if (!b64) return "";
  try {
    return bytesAsText(base64Decode(b64)) ?? b64;
  } catch {
    return b64;
  }
};

export const apiToVault = (entry: Record<string, unknown>): Vault => ({
  cn: first(entry.cn),
  description: first(entry.description),
  ipavaulttype: vaultType(entry.ipavaulttype),
  ipavaultsalt: bytesValueToBase64(entry.ipavaultsalt),
  ipavaultpublickey: publicKeyText(entry.ipavaultpublickey),
  username: first(entry.username),
  service: first(entry.service),
  shared: entry.shared === true || first(entry.shared) === "true",
  member_user: list(entry.member_user),
  member_group: list(entry.member_group),
  member_service: list(entry.member_service),
  owner_user: list(entry.owner_user),
  owner_group: list(entry.owner_group),
  owner_service: list(entry.owner_service),
  attributelevelrights:
    (entry.attributelevelrights as Record<string, string>) ?? {},
  dn: first(entry.dn),
});

export const apiToVaultContainer = (
  entry: Record<string, unknown>
): VaultContainerEntry => ({
  cn: first(entry.cn),
  username: first(entry.username),
  service: first(entry.service),
  shared: entry.shared === true || first(entry.shared) === "true",
  owner_user: list(entry.owner_user),
  owner_group: list(entry.owner_group),
  owner_service: list(entry.owner_service),
  attributelevelrights:
    (entry.attributelevelrights as Record<string, string>) ?? {},
  dn: first(entry.dn),
});

/** Container of a vault listed on a search page. */
export const containerOfVault = (
  vault: Pick<Vault, "username" | "service" | "shared">,
  scope: VaultScope
): VaultContainer => {
  if (scope === "my") return { kind: "own" };
  if (vault.shared) return { kind: "shared" };
  if (vault.service) return { kind: "service", service: vault.service };
  if (vault.username) return { kind: "user", username: vault.username };
  return { kind: "own" };
};

/** Container options of every vault/vaultcontainer command. */
export const containerOptions = (
  container: VaultContainer
): Record<string, string | boolean> => {
  switch (container.kind) {
    case "user":
      return { username: container.username };
    case "service":
      return { service: container.service };
    case "shared":
      return { shared: true };
    default:
      return {};
  }
};

/** Name of the container owner ("" for own/shared). */
export const containerOwnerName = (container: VaultContainer): string =>
  container.kind === "user"
    ? container.username
    : container.kind === "service"
      ? container.service
      : "";

/** Unique key of a vault (the same name can exist in several containers). */
export const vaultKey = (cn: string, container: VaultContainer): string => {
  const owner = containerOwnerName(container);
  return owner ? `${owner}/${cn}` : cn;
};

export const SCOPE_PATHNAME: Record<VaultScope, string> = {
  my: "vaults",
  user: "user-vaults",
  service: "service-vaults",
  shared: "shared-vaults",
};

/** Menu label of the search page of a scope. */
export const SCOPE_TITLE_KEY: Record<VaultScope, QualifiedKey> = {
  my: "nav:items.vaults",
  user: "nav:items.user-vaults",
  service: "nav:items.service-vaults",
  shared: "nav:items.shared-vaults",
};

/** Search page of the vaults of a container. */
export const scopeOfContainer = (container: VaultContainer): VaultScope =>
  container.kind === "own"
    ? "my"
    : container.kind === "user"
      ? "user"
      : container.kind === "service"
        ? "service"
        : "shared";

const seg = encodeURIComponent;
// Principals contain "/": encode twice, Apache refuses %2F in URLs
// (same as the services pages).
const principalSeg = (principal: string) =>
  encodeURIComponent(encodeURIComponent(principal));

/** Undo principalSeg after react-router decoded the segment once. */
export const decodePrincipalParam = (value: string): string => {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
};

/** Details page of a vault (section: settings, member_user, ..., secret). */
export const vaultDetailsPath = (
  cn: string,
  container: VaultContainer,
  section = "settings"
): string => {
  let base: string;
  switch (container.kind) {
    case "user":
      base = `/user-vaults/${seg(container.username)}/${seg(cn)}`;
      break;
    case "service":
      base = `/service-vaults/${principalSeg(container.service)}/${seg(cn)}`;
      break;
    case "shared":
      base = `/shared-vaults/${seg(cn)}`;
      break;
    default:
      base = `/vaults/${seg(cn)}`;
  }
  return section === "settings" ? base : `${base}/${section}`;
};

/** Page of a vault container (owners). */
export const vaultContainerPath = (container: VaultContainer): string => {
  switch (container.kind) {
    case "user":
      return `/vault-containers/user/${seg(container.username)}`;
    case "service":
      return `/vault-containers/service/${principalSeg(container.service)}`;
    case "shared":
      return "/vault-containers/shared";
    default:
      return "/vault-containers/own";
  }
};

/** Container from route params of a details page. */
export const containerFromParams = (
  scope: VaultScope,
  params: { username?: string; service?: string }
): VaultContainer => {
  switch (scope) {
    case "user":
      return { kind: "user", username: params.username ?? "" };
    case "service":
      return {
        kind: "service",
        service: decodePrincipalParam(params.service ?? ""),
      };
    case "shared":
      return { kind: "shared" };
    default:
      return { kind: "own" };
  }
};

/** What the crypto layer needs from a vault. */
export const vaultCryptoInfo = (
  vault: Pick<Vault, "ipavaulttype" | "ipavaultsalt" | "ipavaultpublickey">
): VaultCryptoInfo => ({
  type: vault.ipavaulttype,
  salt: vault.ipavaultsalt ? base64Decode(vault.ipavaultsalt) : undefined,
  publicKeyPem: vault.ipavaultpublickey || undefined,
});

/** Attribute is writable according to attributelevelrights (if present). */
export const isVaultAttrWritable = (
  rights: Record<string, string> | undefined,
  attr: string
): boolean => {
  if (!rights || Object.keys(rights).length === 0) return true;
  return (rights[attr] ?? "").includes("w");
};

/** Member option name of vault_add_member & co. ("services" for services). */
export const memberOption = (kind: MemberKind): string =>
  kind === "service" ? "services" : kind;

/** Attribute of a vault/container holding the members of a kind. */
export const memberAttribute = (
  relation: MemberRelation,
  kind: MemberKind
): keyof Pick<
  Vault,
  | "member_user"
  | "member_group"
  | "member_service"
  | "owner_user"
  | "owner_group"
  | "owner_service"
> => `${relation}_${kind}` as const;
