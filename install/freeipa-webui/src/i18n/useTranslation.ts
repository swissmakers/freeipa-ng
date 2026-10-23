import React from "react";
import { i18n } from "./i18n";
import { Language, Namespace } from "./resources";
import type { TFunction, TKey, TParams } from "./types";

/** @public */
export interface UseTranslationResult<NS extends Namespace> {
  /** Translate a key of namespace NS, or a qualified key "other-ns:key". */
  t: TFunction<NS>;
  /** Current UI language. */
  language: Language;
  /** Change the UI language (persisted as user preference). */
  setLanguage: (language: Language) => Promise<void>;
}

/**
 * React hook giving access to the translations of one namespace.
 *
 * @example
 *   const { t } = useTranslation("certificates");
 *   t("list.title");                       // certificates:list.title
 *   t("common:actions.save");              // shared string
 *   t("list.deleted", { count: 3 });       // plural: deleted_one / deleted_other
 *   t("details.title", { name: cn });      // "{{name}}" interpolation
 */
export const useTranslation = <NS extends Namespace = "common">(
  ns?: NS
): UseTranslationResult<NS> => {
  const revision = React.useSyncExternalStore(
    i18n.subscribe,
    i18n.getRevision,
    i18n.getRevision
  );
  const namespace = (ns ?? "common") as NS;

  return React.useMemo(
    () => ({
      t: (key: TKey<NS>, params?: TParams) =>
        i18n.translate(namespace, key as string, params),
      language: i18n.language,
      setLanguage: (language: Language) =>
        i18n.setLanguage(language, { persist: true }),
    }),
    // revision changes whenever the language changes
    [namespace, revision]
  );
};
