/**
 * Per-browser UI preferences (legacy "Customization" dialog and more):
 * table page size, UI language and colour theme.
 *
 * Stored in localStorage under one key. Exposed as a tiny external store so
 * React components re-render on change (`usePreferences`) and non-React code
 * (i18n, theme, pagination defaults) can read it synchronously.
 */
import React from "react";

export type ThemePreference = "system" | "light" | "dark";

/** @public */
export interface Preferences {
  /** Default number of rows in paginated tables (legacy: 20). */
  tablePageSize: number;
  /** UI language, or "auto" to follow the browser. */
  language: string;
  /** Colour theme. */
  theme: ThemePreference;
}

export const PREFERENCES_STORAGE_KEY = "freeipa-ng.ui.preferences";

export const DEFAULT_PREFERENCES: Preferences = {
  tablePageSize: 10,
  language: "auto",
  theme: "system",
};

export const MIN_PAGE_SIZE = 1;
export const MAX_PAGE_SIZE = 1000;

type Listener = () => void;
const listeners = new Set<Listener>();

const sanitize = (raw: unknown): Preferences => {
  const prefs = { ...DEFAULT_PREFERENCES };
  if (raw && typeof raw === "object") {
    const value = raw as Record<string, unknown>;
    const size = Number(value.tablePageSize);
    if (
      Number.isInteger(size) &&
      size >= MIN_PAGE_SIZE &&
      size <= MAX_PAGE_SIZE
    ) {
      prefs.tablePageSize = size;
    }
    if (typeof value.language === "string" && value.language !== "") {
      prefs.language = value.language;
    }
    if (
      value.theme === "light" ||
      value.theme === "dark" ||
      value.theme === "system"
    ) {
      prefs.theme = value.theme;
    }
  }
  return prefs;
};

const read = (): Preferences => {
  try {
    const stored = window.localStorage.getItem(PREFERENCES_STORAGE_KEY);
    return sanitize(stored ? JSON.parse(stored) : null);
  } catch {
    return { ...DEFAULT_PREFERENCES };
  }
};

let current: Preferences | null = null;

export const getPreferences = (): Preferences => {
  if (current === null) {
    current = read();
  }
  return current;
};

export const setPreferences = (changes: Partial<Preferences>) => {
  const next = sanitize({ ...getPreferences(), ...changes });
  current = next;
  try {
    window.localStorage.setItem(PREFERENCES_STORAGE_KEY, JSON.stringify(next));
  } catch {
    // storage disabled (private mode): keep the in-memory value
  }
  listeners.forEach((listener) => listener());
};

/** Only for unit tests. */
export const resetPreferencesForTests = () => {
  current = null;
  try {
    window.localStorage.removeItem(PREFERENCES_STORAGE_KEY);
  } catch {
    // ignore
  }
  listeners.forEach((listener) => listener());
};

const subscribePreferences = (listener: Listener) => {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
};

/** Current preferences; re-renders the component when they change. */
export const usePreferences = (): Preferences =>
  React.useSyncExternalStore(
    subscribePreferences,
    getPreferences,
    getPreferences
  );
