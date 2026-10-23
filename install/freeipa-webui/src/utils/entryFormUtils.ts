/**
 * Helpers of the settings forms of the "idoverrides-radius-idranges" area
 * (ID override user/group, RADIUS server and ID range details). The forms
 * keep the editable attributes as strings (single-valued) or string lists
 * (multi-valued) and send only the changed ones to `<object>_mod`.
 */
import React from "react";

export type FormValue = string | string[];
export type FormValues = Record<string, FormValue>;

/** Attribute-level rights of an entry (`<object>_show` with `rights: true`). */
export type AttributeRights = Record<string, string>;

const scalarToString = (value: unknown): string => {
  if (value === undefined || value === null) return "";
  if (typeof value === "object" && "__base64__" in value) {
    return String((value as { __base64__: unknown }).__base64__);
  }
  return String(value);
};

/** First value of an IPA attribute as string ("" when unset). */
export const firstValue = (
  entry: Record<string, unknown> | undefined,
  attr: string
): string => {
  const raw = entry?.[attr];
  return scalarToString(Array.isArray(raw) ? raw[0] : raw);
};

/** All values of a (multi-valued) IPA attribute as strings. */
export const listValue = (
  entry: Record<string, unknown> | undefined,
  attr: string
): string[] => {
  const raw = entry?.[attr];
  if (raw === undefined || raw === null) return [];
  return (Array.isArray(raw) ? raw : [raw]).map(scalarToString);
};

/** `attributelevelrights` of an entry (empty when the server sent none). */
export const rightsOf = (
  entry: Record<string, unknown> | undefined
): AttributeRights => {
  const rights = entry?.attributelevelrights;
  return rights && typeof rights === "object"
    ? (rights as AttributeRights)
    : {};
};

const hasWrite = (right: string | undefined) =>
  typeof right === "string" && right.includes("w");

/**
 * Whether the logged-in identity may write `attr` (same rule as the legacy
 * UI and `ipaObjectUtils.isWritable`): its own right, or the right on "*",
 * or - when the attribute has no rights entry - the right on objectclass.
 * Without any rights information the attribute is assumed writable (the
 * server decides).
 */
export const isAttrWritable = (rights: AttributeRights, attr: string) => {
  if (Object.keys(rights).length === 0) return true;
  if (hasWrite(rights[attr]) || hasWrite(rights["*"])) return true;
  return rights[attr] === undefined && hasWrite(rights["objectclass"]);
};

const sameValue = (a: FormValue | undefined, b: FormValue | undefined) => {
  if (Array.isArray(a) || Array.isArray(b)) {
    const left = Array.isArray(a) ? a : a ? [a] : [];
    const right = Array.isArray(b) ? b : b ? [b] : [];
    return left.length === right.length && left.every((v, i) => v === right[i]);
  }
  return (a ?? "") === (b ?? "");
};

/** Values of `current` that differ from `original`. */
export const changedValues = (
  original: FormValues,
  current: FormValues
): FormValues => {
  const changes: FormValues = {};
  for (const [name, value] of Object.entries(current)) {
    const normalized = Array.isArray(value) ? value : value.trim();
    if (!sameValue(original[name], normalized)) {
      changes[name] = normalized;
    }
  }
  return changes;
};

/** Whole number >= 0; an empty value is valid when `optional`. */
export const isValidUnsignedInt = (value: string, optional = true) => {
  const trimmed = value.trim();
  if (trimmed === "") return optional;
  return /^\d+$/.test(trimmed);
};

export interface EntryForm {
  /** Values shown in the form. */
  values: FormValues;
  /** Current value of a single-valued attribute. */
  text: (name: string) => string;
  /** Current values of a multi-valued attribute. */
  list: (name: string) => string[];
  setValue: (name: string, value: FormValue) => void;
  /** Back to the loaded values. */
  revert: () => void;
  /** Changed attributes (to send to `<object>_mod`). */
  changes: FormValues;
  isModified: boolean;
}

/**
 * Form state that starts from (and follows reloads of) the loaded values.
 * A new `original` object (after saving or refreshing) replaces the edited
 * values.
 */
export const useEntryForm = (original: FormValues | undefined): EntryForm => {
  const [values, setValues] = React.useState<FormValues>(original ?? {});
  const [loaded, setLoaded] = React.useState(original);
  if (original !== loaded) {
    setLoaded(original);
    setValues(original ?? {});
  }

  const changes = React.useMemo(
    () => (original ? changedValues(original, values) : {}),
    [original, values]
  );

  return {
    values,
    text: (name) => {
      const value = values[name];
      return Array.isArray(value) ? (value[0] ?? "") : (value ?? "");
    },
    list: (name) => {
      const value = values[name];
      return Array.isArray(value) ? value : value ? [value] : [];
    },
    setValue: (name, value) =>
      setValues((previous) => ({ ...previous, [name]: value })),
    revert: () => setValues(original ?? {}),
    changes,
    isModified: Object.keys(changes).length > 0,
  };
};

/**
 * Certificate text (PEM with or without header/footer, or plain base64) to
 * the base64 DER the API expects; "" when the text is not base64.
 */
export const certificateToBase64 = (text: string) => {
  const base64 = text
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");
  return /^[A-Za-z0-9+/]+={0,2}$/.test(base64) ? base64 : "";
};

/** base64 DER certificate as PEM text (64 characters per line). */
export const base64ToPem = (base64: string) =>
  "-----BEGIN CERTIFICATE-----\n" +
  (base64.match(/.{1,64}/g) ?? []).join("\n") +
  "\n-----END CERTIFICATE-----\n";
