/**
 * Translation catalog registry.
 *
 * English is the source language: its catalogs are bundled with the main
 * chunk and define the set of valid keys (see `types.ts`). The other
 * languages are loaded lazily, one small chunk per namespace, when the user
 * selects them.
 *
 * Every UI area owns exactly one namespace file per language:
 *   src/i18n/locales/<lang>/<namespace>.json
 * All namespaces are pre-registered here, so page agents only ever edit
 * their own JSON files and never this file.
 */
// Shared namespaces (owned by the foundation)
import common from "./locales/en/common.json";
import nav from "./locales/en/nav.json";
import app from "./locales/en/app.json";
// Area namespaces (one per work area)
import certificates from "./locales/en/certificates.json";
import casProfiles from "./locales/en/cas-profiles.json";
import caacl from "./locales/en/caacl.json";
import vaults from "./locales/en/vaults.json";
import topologyServers from "./locales/en/topology-servers.json";
import topologyReplication from "./locales/en/topology-replication.json";
import hbactest from "./locales/en/hbactest.json";
import automountSelinux from "./locales/en/automount-selinux.json";
import idoverridesRadiusIdranges from "./locales/en/idoverrides-radius-idranges.json";
import miscConfig from "./locales/en/misc-config.json";
import apiBrowser from "./locales/en/api-browser.json";
import selfService from "./locales/en/self-service.json";
import loginPages from "./locales/en/login-pages.json";

export const EN_RESOURCES = {
  common,
  nav,
  app,
  certificates,
  "cas-profiles": casProfiles,
  caacl,
  vaults,
  "topology-servers": topologyServers,
  "topology-replication": topologyReplication,
  hbactest,
  "automount-selinux": automountSelinux,
  "idoverrides-radius-idranges": idoverridesRadiusIdranges,
  "misc-config": miscConfig,
  "api-browser": apiBrowser,
  "self-service": selfService,
  "login-pages": loginPages,
};

export type Resources = typeof EN_RESOURCES;
export type Namespace = keyof Resources;

export const NAMESPACES = Object.keys(EN_RESOURCES) as Namespace[];

export const SOURCE_LANGUAGE = "en";
export const SUPPORTED_LANGUAGES = ["en", "de", "fr", "it"] as const;
export type Language = (typeof SUPPORTED_LANGUAGES)[number];

/** Native language names, shown in the language selector. */
export const LANGUAGE_NAMES: Record<Language, string> = {
  en: "English",
  de: "Deutsch",
  fr: "Français",
  it: "Italiano",
};

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Catalog = Record<string, any>;

type CatalogModule = { default: Catalog };

// Lazy loaders for every non-English catalog, keyed by "./locales/<lang>/<ns>.json"
const LAZY_CATALOGS = import.meta.glob<CatalogModule>([
  "./locales/*/*.json",
  "!./locales/en/*.json",
]);

/**
 * Load all namespaces of a language. Missing files resolve to an empty
 * catalog (the English text is used as fallback).
 */
export const loadLanguageCatalogs = async (
  language: Language
): Promise<Partial<Record<Namespace, Catalog>>> => {
  if (language === SOURCE_LANGUAGE) {
    return EN_RESOURCES;
  }
  const entries = await Promise.all(
    NAMESPACES.map(async (ns) => {
      const loader = LAZY_CATALOGS[`./locales/${language}/${ns}.json`];
      if (!loader) return [ns, {}] as const;
      const module = await loader();
      return [ns, module.default] as const;
    })
  );
  return Object.fromEntries(entries) as Partial<Record<Namespace, Catalog>>;
};
