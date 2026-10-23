/**
 * Colour theme handling (PatternFly 6 dark theme).
 *
 * PatternFly switches every design token when the class `pf-v6-theme-dark`
 * is set on the <html> element. Components must therefore only use PF
 * tokens (var(--pf-t--global--...)) and never hard-coded colours.
 */
import React from "react";
import {
  getPreferences,
  setPreferences,
  ThemePreference,
  usePreferences,
} from "src/preferences/preferences";

export const DARK_THEME_CLASS = "pf-v6-theme-dark";
const DARK_QUERY = "(prefers-color-scheme: dark)";

type ResolvedTheme = "light" | "dark";

const systemPrefersDark = (): boolean =>
  typeof window !== "undefined" &&
  typeof window.matchMedia === "function" &&
  window.matchMedia(DARK_QUERY).matches;

export const resolveTheme = (preference: ThemePreference): ResolvedTheme => {
  if (preference === "system") {
    return systemPrefersDark() ? "dark" : "light";
  }
  return preference;
};

export const applyTheme = (preference: ThemePreference): ResolvedTheme => {
  const resolved = resolveTheme(preference);
  if (typeof document !== "undefined") {
    document.documentElement.classList.toggle(
      DARK_THEME_CLASS,
      resolved === "dark"
    );
  }
  return resolved;
};

let mediaListenerInstalled = false;

/** Apply the saved theme and follow OS changes while "system" is selected. */
export const initTheme = () => {
  applyTheme(getPreferences().theme);
  if (
    !mediaListenerInstalled &&
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function"
  ) {
    const media = window.matchMedia(DARK_QUERY);
    const onChange = () => {
      if (getPreferences().theme === "system") applyTheme("system");
    };
    if (typeof media.addEventListener === "function") {
      media.addEventListener("change", onChange);
    }
    mediaListenerInstalled = true;
  }
};

/** @public */
export const setThemePreference = (theme: ThemePreference) => {
  setPreferences({ theme });
  applyTheme(theme);
};

/** Current theme preference, the effective theme and a setter. */
export const useTheme = () => {
  const { theme } = usePreferences();
  const resolved = React.useMemo(() => resolveTheme(theme), [theme]);
  return {
    preference: theme,
    resolved,
    setPreference: setThemePreference,
    toggle: () => setThemePreference(resolved === "dark" ? "light" : "dark"),
  };
};
