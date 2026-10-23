/**
 * Consistency of the translation catalogs: every namespace exists in every
 * language, the translations have exactly the keys of the English source
 * and use the same {{placeholders}}.
 */
import { describe, expect, it } from "vitest";
import { readdirSync, readFileSync } from "fs";
import path from "path";
import { NAMESPACES, SUPPORTED_LANGUAGES } from "./resources";

const LOCALES = path.join(__dirname, "locales");

type Catalog = Record<string, unknown>;

const load = (lang: string, ns: string): Catalog =>
  JSON.parse(readFileSync(path.join(LOCALES, lang, `${ns}.json`), "utf-8"));

const flatten = (catalog: Catalog, prefix = ""): Record<string, string> =>
  Object.entries(catalog).reduce<Record<string, string>>((acc, [k, v]) => {
    if (typeof v === "string") {
      acc[prefix + k] = v;
    } else if (v && typeof v === "object") {
      Object.assign(acc, flatten(v as Catalog, `${prefix}${k}.`));
    } else {
      acc[prefix + k] = String(v);
    }
    return acc;
  }, {});

const placeholders = (text: string) =>
  (text.match(/\{\{\s*[\w.-]+\s*\}\}/g) ?? [])
    .map((p) => p.replace(/\s/g, ""))
    .sort();

describe("translation catalogs", () => {
  it("has a file for every registered namespace and language", () => {
    for (const lang of SUPPORTED_LANGUAGES) {
      const files = readdirSync(path.join(LOCALES, lang)).sort();
      expect(files).toEqual(NAMESPACES.map((ns) => `${ns}.json`).sort());
    }
  });

  for (const ns of NAMESPACES) {
    const source = flatten(load("en", ns));
    for (const lang of SUPPORTED_LANGUAGES.filter((l) => l !== "en")) {
      it(`${lang}/${ns}.json has the keys and placeholders of en/${ns}.json`, () => {
        const translated = flatten(load(lang, ns));
        expect(Object.keys(translated).sort()).toEqual(
          Object.keys(source).sort()
        );
        for (const [key, text] of Object.entries(source)) {
          expect(placeholders(translated[key]), `${lang}/${ns}:${key}`).toEqual(
            placeholders(text)
          );
          expect(translated[key].trim(), `${lang}/${ns}:${key}`).not.toBe("");
        }
      });
    }
  }

  it("only contains string leaves", () => {
    for (const lang of SUPPORTED_LANGUAGES) {
      for (const ns of NAMESPACES) {
        const walk = (node: unknown, where: string) => {
          if (typeof node === "string") return;
          expect(
            node !== null && typeof node === "object" && !Array.isArray(node),
            where
          ).toBe(true);
          for (const [k, v] of Object.entries(node as Catalog)) {
            walk(v, `${where}.${k}`);
          }
        };
        walk(load(lang, ns), `${lang}/${ns}`);
      }
    }
  });
});
