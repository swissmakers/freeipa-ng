import { afterEach, describe, expect, it } from "vitest";
import {
  DEFAULT_PREFERENCES,
  getPreferences,
  PREFERENCES_STORAGE_KEY,
  resetPreferencesForTests,
  setPreferences,
} from "./preferences";
import { applyTheme, DARK_THEME_CLASS, resolveTheme } from "src/theme/theme";
import { parsePerPage } from "src/hooks/useListPageSearchParams";

afterEach(() => resetPreferencesForTests());

describe("preferences", () => {
  it("has defaults", () => {
    expect(getPreferences()).toEqual(DEFAULT_PREFERENCES);
  });

  it("persists in localStorage and sanitizes values", () => {
    setPreferences({ tablePageSize: 50, theme: "dark" });
    expect(
      JSON.parse(window.localStorage.getItem(PREFERENCES_STORAGE_KEY)!)
    ).toMatchObject({ tablePageSize: 50, theme: "dark" });
    setPreferences({ tablePageSize: -3 } as never);
    expect(getPreferences().tablePageSize).toBe(
      DEFAULT_PREFERENCES.tablePageSize
    );
  });

  it("ignores corrupt storage", () => {
    window.localStorage.setItem(PREFERENCES_STORAGE_KEY, "{not json");
    resetPreferencesForTests();
    window.localStorage.setItem(PREFERENCES_STORAGE_KEY, "{not json");
    expect(getPreferences()).toEqual(DEFAULT_PREFERENCES);
  });

  it("is the default page size of list pages", () => {
    setPreferences({ tablePageSize: 20 });
    expect(parsePerPage(null)).toBe(20);
    expect(parsePerPage("50")).toBe(50);
  });
});

describe("theme", () => {
  it("applies the PatternFly dark theme class", () => {
    applyTheme("dark");
    expect(document.documentElement).toHaveClass(DARK_THEME_CLASS);
    applyTheme("light");
    expect(document.documentElement).not.toHaveClass(DARK_THEME_CLASS);
    expect(resolveTheme("light")).toBe("light");
    // jsdom has no matchMedia: "system" resolves to light
    expect(resolveTheme("system")).toBe("light");
  });
});
