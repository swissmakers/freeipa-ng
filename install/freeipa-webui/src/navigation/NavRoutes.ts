/**
 * Navigation helpers on top of the menu registry (menu/menuRegistry.ts):
 * menu lookup by path for highlighting, breadcrumbs and browser titles.
 *
 * The menu itself is declared in menu/menuSpec.ts (all legacy entries, per
 * profile) and extended by the area route modules (routes/<area>.tsx).
 */
import { BreadCrumbItem } from "src/components/layouts/BreadCrumb";
import { ConfigurationSettings } from "src/utils/configurationSettings";
import { BRANDING } from "src/branding/branding";
import { i18n, QualifiedKey } from "src/i18n";
import { buildMenu, findMenuChain } from "./menu/menuRegistry";
import { AREA_MENU_CONTRIBUTIONS } from "./routes";
import type { MenuNode } from "./types";

// Navigation
export const URL_PREFIX = import.meta.env.BASE_URL;
const BASE_TITLE = BRANDING.titleBase;

const FALLBACK_SETTINGS: Pick<ConfigurationSettings, "profile" | "features"> = {
  profile: "admin",
  features: { dns: true, ca: true, kra: true, trust: true },
};

/** Menu tree for the current profile and server features. */
export const getNavigationRoutes = (
  configurationSettings: Partial<ConfigurationSettings> = {}
): MenuNode[] =>
  buildMenu(
    configurationSettings.profile ?? FALLBACK_SETTINGS.profile,
    configurationSettings.features ?? FALLBACK_SETTINGS.features,
    AREA_MENU_CONTRIBUTIONS
  );

const menuLabel = (node: MenuNode) =>
  node.labelKey.includes(":")
    ? i18n.t(node.labelKey as QualifiedKey)
    : i18n.t(`nav:${node.labelKey}` as QualifiedKey);

/**
 * Given a path, returns the ids of its menu chain (section, group, link)
 * @example "active-users" --> ["identity", "users", "active-users"]
 */
export const getGroupByPath = (
  path: string,
  configurationSettings?: Partial<ConfigurationSettings>
) =>
  findMenuChain(getNavigationRoutes(configurationSettings), path).map(
    (node) => node.id
  );

/**
 * Given a path, returns its breadcrumb path (menu chain without section)
 * @example "active-users" --> [{ name: "Users", url: ""}, {name: "Active users", url: "active-users"}]
 */
export const getBreadCrumbByPath = (
  path: string,
  configurationSettings?: Partial<ConfigurationSettings>
): BreadCrumbItem[] => {
  const chain = findMenuChain(getNavigationRoutes(configurationSettings), path);
  const withoutSection =
    chain.length > 1 && chain[0].path === undefined ? chain.slice(1) : chain;
  return withoutSection.map((node) => ({
    name: menuLabel(node),
    url: node.path ?? "",
  }));
};

/**
 * Given a path, returns its browser title
 * @example "active-users" --> "Identity Management - Active users"
 */
export const getTitleByPath = (
  path: string,
  configurationSettings?: Partial<ConfigurationSettings>
) => {
  const chain = findMenuChain(getNavigationRoutes(configurationSettings), path);
  if (chain.length === 0) return BASE_TITLE;
  return `${BASE_TITLE} - ${menuLabel(chain[chain.length - 1])}`;
};
