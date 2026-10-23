/**
 * Types of the navigation registries (routes and menu).
 * See doc/designs/ng/02-registries.md.
 */
import React from "react";
import type { UiProfile } from "src/utils/identityUtils";
import type { KeyOf, QualifiedKey } from "src/i18n";

/** Work areas. Each area owns `src/navigation/routes/<area>.tsx`. */
export const AREAS = [
  "core",
  "certificates",
  "cas-profiles",
  "caacl",
  "vaults",
  "topology-servers",
  "topology-replication",
  "hbactest",
  "automount-selinux",
  "idoverrides-radius-idranges",
  "misc-config",
  "api-browser",
  "self-service",
  "login-pages",
] as const;
export type AreaId = (typeof AREAS)[number];

/** Server features that hide menu entries and routes when disabled. */
/** @public */
export type FeatureFlag = "dns" | "ca" | "kra" | "trust";
export type FeatureFlags = Record<FeatureFlag, boolean>;

export const ALL_PROFILES: UiProfile[] = [
  "admin",
  "self-service",
  "ad-self-service",
];

/**
 * A route of the application. Converted to react-router RouteObjects by
 * AppRoutes after filtering by profile and feature.
 */
export interface AppRoute {
  /** Path segment relative to the parent ("vaults", ":cn", "member_user"). */
  path?: string;
  index?: boolean;
  element?: React.ReactNode;
  children?: AppRoute[];
  /** Profiles allowed to use this route (inherited by children). */
  profiles?: UiProfile[];
  /** Route only exists when the server feature is enabled. */
  feature?: FeatureFlag;
}

/** Menu entry; groups have children, links have a path. */
export interface MenuNode {
  /** Unique id, kebab-case; also used for `data-cy="nav-link-<id>"`. */
  id: string;
  /**
   * Label: key of the "nav" namespace ("items.hosts") or a qualified key of
   * the area's own namespace ("vaults:menu.archive") for contributed entries.
   */
  labelKey: KeyOf<"nav"> | QualifiedKey;
  /** Route path of a link entry (no leading slash). */
  path?: string;
  children?: MenuNode[];
  feature?: FeatureFlag;
  /** Area that implements the page (documentation, placeholder). */
  area?: AreaId;
}

/** Additional menu entry contributed by an area module. */
export interface MenuContribution {
  /** Profiles whose menu gets the entry. Default: ["admin"]. */
  profiles?: UiProfile[];
  /** Id of the parent group, or undefined for top level. */
  parentId?: string;
  /** Insert after the sibling with this id (default: append). */
  after?: string;
  node: MenuNode;
}

/** What every `src/navigation/routes/<area>.tsx` exports by default. */
export interface AreaRouteModule {
  area: AreaId;
  /** Routes rendered inside the application layout (logged in). */
  routes?: AppRoute[];
  /** Default `profiles` of `routes` (default: ["admin"]). */
  defaultProfiles?: UiProfile[];
  /** Routes that only exist while logged out (login, reset password). */
  anonymousRoutes?: AppRoute[];
  /** Routes that always exist, without layout (sync OTP, browser setup). */
  publicRoutes?: AppRoute[];
  /** Extra menu entries (all legacy entries are pre-declared in menuSpec). */
  menu?: MenuContribution[];
}
