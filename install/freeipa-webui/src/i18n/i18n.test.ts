import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { act, renderHook } from "@testing-library/react";
import {
  i18n,
  matchLanguage,
  detectLanguage,
  isSupportedLanguage,
} from "./i18n";
import { useTranslation } from "./useTranslation";
import {
  resetPreferencesForTests,
  setPreferences,
  getPreferences,
} from "src/preferences/preferences";

describe("i18n", () => {
  beforeEach(async () => {
    resetPreferencesForTests();
    await i18n.setLanguage("en");
  });

  afterEach(async () => {
    await i18n.setLanguage("en");
  });

  it("translates keys of the common namespace and qualified keys", () => {
    expect(i18n.t("actions.save")).toBe("Save");
    expect(i18n.t("app:userMenu.about")).toBe("About");
    expect(i18n.translate("nav", "items.hosts")).toBe("Hosts");
  });

  it("interpolates {{params}} and keeps unknown placeholders", () => {
    expect(i18n.t("common:messages.truncated", { counter: 100 })).toBe(
      "Query returned more results than the configured size limit. Displaying the first 100 results."
    );
    expect(i18n.t("common:messages.httpError")).toBe("HTTP error {{status}}");
  });

  it("selects plural forms with count", () => {
    i18n.addCatalogs("en", {
      certificates: {
        found_one: "{{count}} certificate",
        found_other: "{{count}} certificates",
      },
    });
    expect(i18n.translate("certificates", "found", { count: 1 })).toBe(
      "1 certificate"
    );
    expect(i18n.translate("certificates", "found", { count: 5 })).toBe(
      "5 certificates"
    );
  });

  it("returns defaultValue or the key for missing keys", () => {
    expect(i18n.translate("vaults", "does.not.exist")).toBe("does.not.exist");
    expect(
      i18n.translate("vaults", "does.not.exist", { defaultValue: "Fallback" })
    ).toBe("Fallback");
  });

  it("loads German lazily and falls back to English per key", async () => {
    await i18n.setLanguage("de");
    expect(i18n.language).toBe("de");
    expect(i18n.t("actions.save")).toBe("Speichern");
    expect(document.documentElement.lang).toBe("de");
    // key only present in English
    i18n.addCatalogs("en", { vaults: { onlyEnglish: "Only English" } });
    expect(i18n.translate("vaults", "onlyEnglish")).toBe("Only English");
  });

  it("loads French and Italian", async () => {
    await i18n.setLanguage("fr");
    expect(i18n.t("actions.cancel")).toBe("Annuler");
    await i18n.setLanguage("it");
    expect(i18n.t("actions.cancel")).toBe("Annulla");
  });

  it("persists the language only when asked", async () => {
    await i18n.setLanguage("fr");
    expect(getPreferences().language).toBe("auto");
    await i18n.setLanguage("it", { persist: true });
    expect(getPreferences().language).toBe("it");
  });

  it("matches browser languages", () => {
    expect(matchLanguage(["de-CH", "en"])).toBe("de");
    expect(matchLanguage(["fr_CH"])).toBe("fr");
    expect(matchLanguage(["rm-CH", "it-CH"])).toBe("it");
    expect(matchLanguage(["ja"])).toBe("en");
    expect(isSupportedLanguage("de")).toBe(true);
    expect(isSupportedLanguage("xx")).toBe(false);
  });

  it("prefers the saved language over the browser", () => {
    setPreferences({ language: "it" });
    expect(detectLanguage()).toBe("it");
    setPreferences({ language: "auto" });
    expect(detectLanguage()).toBe(matchLanguage(navigator.languages));
  });

  it("useTranslation re-renders on language change", async () => {
    const { result } = renderHook(() => useTranslation("app"));
    expect(result.current.t("userMenu.logout")).toBe("Log out");
    expect(result.current.t("common:actions.ok")).toBe("OK");
    await act(async () => {
      await result.current.setLanguage("de");
    });
    expect(result.current.language).toBe("de");
    expect(result.current.t("userMenu.logout")).toBe("Abmelden");
  });

  it("types keys at compile time", () => {
    const { result } = renderHook(() => useTranslation("app"));
    // @ts-expect-error unknown key of the "app" namespace
    expect(result.current.t("userMenu.doesNotExist")).toBe(
      "userMenu.doesNotExist"
    );
    // @ts-expect-error unknown namespace prefix
    result.current.t("nope:key");
  });
});
