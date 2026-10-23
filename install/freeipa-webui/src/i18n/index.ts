/**
 * Public i18n API. See doc/designs/ng/03-i18n.md.
 *
 *   import { useTranslation } from "src/i18n";
 *   const { t } = useTranslation("vaults");
 */
export { i18n, matchLanguage, isSupportedLanguage } from "./i18n";
/** @public */
export { detectLanguage } from "./i18n";
export { useTranslation } from "./useTranslation";
export { LANGUAGE_NAMES, SUPPORTED_LANGUAGES } from "./resources";
/** @public */
export { NAMESPACES, SOURCE_LANGUAGE } from "./resources";
/** @public */
export type { UseTranslationResult } from "./useTranslation";
/** @public */
export type { Language, Namespace } from "./resources";
/** @public */
export type { TFunction, TKey, TParams, QualifiedKey } from "./types";
export type { KeyOf } from "./types";
