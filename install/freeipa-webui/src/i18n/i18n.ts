/**
 * Minimal client-side i18n for the freeipa-ng web UI.
 *
 * - JSON catalogs per language and namespace (src/i18n/locales/<lang>/<ns>.json)
 * - `{{name}}` interpolation, CLDR plurals via `count` (`key_one`, `key_other`)
 * - English fallback for missing keys, the key itself as last resort
 * - external store (no React context needed): components subscribe through
 *   `useTranslation`, non-React code calls `i18n.t()`
 */
import {
  Catalog,
  EN_RESOURCES,
  Language,
  loadLanguageCatalogs,
  Namespace,
  NAMESPACES,
  SOURCE_LANGUAGE,
  SUPPORTED_LANGUAGES,
} from "./resources";
import type { KeyOf, QualifiedKey, TParams } from "./types";
import { getPreferences, setPreferences } from "src/preferences/preferences";

type Listener = () => void;

const catalogs: Partial<Record<Language, Partial<Record<Namespace, Catalog>>>> =
  {
    en: EN_RESOURCES,
  };

let currentLanguage: Language = SOURCE_LANGUAGE;
let revision = 0;
const listeners = new Set<Listener>();
const pluralRules = new Map<Language, Intl.PluralRules>();

const notify = () => {
  revision++;
  listeners.forEach((listener) => listener());
};

export const isSupportedLanguage = (value: unknown): value is Language =>
  typeof value === "string" &&
  (SUPPORTED_LANGUAGES as readonly string[]).includes(value);

/**
 * Best supported language for a list of BCP 47 tags (e.g. navigator.languages):
 * "de-CH" -> "de", unknown -> "en".
 */
export const matchLanguage = (tags: readonly string[]): Language => {
  for (const tag of tags) {
    const primary = tag.toLowerCase().split(/[-_]/)[0];
    if (isSupportedLanguage(primary)) return primary;
  }
  return SOURCE_LANGUAGE;
};

/** Language from the saved preference, else from the browser. */
export const detectLanguage = (): Language => {
  const preferred = getPreferences().language;
  if (isSupportedLanguage(preferred)) return preferred;
  if (typeof navigator !== "undefined") {
    const tags =
      navigator.languages && navigator.languages.length > 0
        ? navigator.languages
        : [navigator.language];
    return matchLanguage(tags.filter(Boolean));
  }
  return SOURCE_LANGUAGE;
};

const lookup = (
  language: Language,
  ns: Namespace,
  path: string
): string | undefined => {
  const catalog = catalogs[language]?.[ns];
  if (!catalog) return undefined;
  let node: unknown = catalog;
  for (const part of path.split(".")) {
    if (node === null || typeof node !== "object") return undefined;
    node = (node as Record<string, unknown>)[part];
  }
  return typeof node === "string" ? node : undefined;
};

const getPluralRules = (language: Language) => {
  let rules = pluralRules.get(language);
  if (!rules) {
    rules = new Intl.PluralRules(language);
    pluralRules.set(language, rules);
  }
  return rules;
};

const resolve = (
  language: Language,
  ns: Namespace,
  path: string,
  count: number | undefined
): string | undefined => {
  if (count !== undefined) {
    const category = getPluralRules(language).select(count);
    return (
      (count === 0 ? lookup(language, ns, `${path}_zero`) : undefined) ??
      lookup(language, ns, `${path}_${category}`) ??
      lookup(language, ns, `${path}_other`) ??
      lookup(language, ns, path)
    );
  }
  return lookup(language, ns, path);
};

const interpolate = (text: string, params?: TParams) => {
  if (!params) return text;
  return text.replace(/\{\{\s*([\w.-]+)\s*\}\}/g, (match, name: string) => {
    const value = params[name];
    return value === undefined ? match : String(value);
  });
};

const splitKey = (defaultNs: Namespace, key: string): [Namespace, string] => {
  const idx = key.indexOf(":");
  if (idx > 0) {
    const ns = key.slice(0, idx);
    if ((NAMESPACES as string[]).includes(ns)) {
      return [ns as Namespace, key.slice(idx + 1)];
    }
  }
  return [defaultNs, key];
};

/** Translate `key` (optionally `ns:key`) in the current language. */
const translate = (
  defaultNs: Namespace,
  key: string,
  params?: TParams
): string => {
  const [ns, path] = splitKey(defaultNs, key);
  const count = params?.count;
  const text =
    resolve(currentLanguage, ns, path, count) ??
    (currentLanguage !== SOURCE_LANGUAGE
      ? resolve(SOURCE_LANGUAGE, ns, path, count)
      : undefined);
  if (text === undefined) {
    if (import.meta.env.DEV) {
      console.warn(`[i18n] missing key "${ns}:${path}"`);
    }
    return interpolate(params?.defaultValue ?? path, params);
  }
  return interpolate(text, params);
};

const applyDocumentLanguage = (language: Language) => {
  if (typeof document !== "undefined") {
    document.documentElement.lang = language;
  }
};

/**
 * Switch the UI language. Catalogs are loaded first, so the UI never shows a
 * half-translated state. `persist` stores the choice as user preference.
 */
const setLanguage = async (
  language: Language,
  options: { persist?: boolean } = {}
): Promise<void> => {
  if (!isSupportedLanguage(language)) return;
  if (!catalogs[language]) {
    try {
      catalogs[language] = await loadLanguageCatalogs(language);
    } catch (error) {
      console.error(`[i18n] failed to load catalogs for ${language}`, error);
      return;
    }
  }
  if (options.persist) {
    setPreferences({ language });
  }
  if (currentLanguage !== language) {
    currentLanguage = language;
    applyDocumentLanguage(language);
    notify();
  }
};

/** Detect and load the initial language (called once at startup). */
const init = async (): Promise<void> => {
  applyDocumentLanguage(currentLanguage);
  await setLanguage(detectLanguage());
};

const subscribe = (listener: Listener) => {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
};

export const i18n = {
  /**
   * Translate outside React components. Keys are qualified ("app:about.title")
   * or belong to the "common" namespace.
   */
  t: (key: QualifiedKey | KeyOf<"common">, params?: TParams) =>
    translate("common", key, params),
  /** Translate a key of the given namespace. */
  translate,
  init,
  setLanguage,
  subscribe,
  getRevision: () => revision,
  get language(): Language {
    return currentLanguage;
  },
  /** Only for unit tests: register catalogs without loading chunks. */
  addCatalogs: (
    language: Language,
    resources: Partial<Record<Namespace, Catalog>>
  ) => {
    catalogs[language] = { ...(catalogs[language] ?? {}), ...resources };
  },
};
