import type { Namespace, Resources } from "./resources";

/** CLDR plural categories used as key suffixes: `items_one`, `items_other`. */
type PluralCategory = "zero" | "one" | "two" | "few" | "many" | "other";

type StripPlural<K extends string> = K extends `${infer Base}_${PluralCategory}`
  ? Base
  : K;

// Depth counter: catalogs are nested at most 6 levels deep
type Prev = [never, 0, 1, 2, 3, 4, 5];

/**
 * All dotted leaf paths of a catalog object. Plural variants are also
 * addressable by their base key (`items` for `items_one` / `items_other`).
 */
type Leaves<T, Prefix extends string = "", Depth extends number = 6> = [
  Depth,
] extends [never]
  ? never
  : T extends object
    ? {
        [K in keyof T & string]: T[K] extends string
          ? `${Prefix}${K}` | StripPlural<`${Prefix}${K}`>
          : Leaves<T[K], `${Prefix}${K}.`, Prev[Depth]>;
      }[keyof T & string]
    : never;

/** Keys of one namespace (without namespace prefix). */
export type KeyOf<NS extends Namespace> = Leaves<Resources[NS]>;

/** Fully qualified key of any namespace: `common:actions.save`. */
export type QualifiedKey = {
  [NS in Namespace]: `${NS}:${KeyOf<NS>}`;
}[Namespace];

/** Key accepted by `t()` bound to namespace NS. */
export type TKey<NS extends Namespace> = KeyOf<NS> | QualifiedKey;

/**
 * Interpolation values (`{{name}}` in the catalog). `count` also selects
 * the plural form; `defaultValue` is returned when the key is missing.
 */
export type TParams = {
  count?: number;
  defaultValue?: string;
  [name: string]: string | number | undefined;
};

export type TFunction<NS extends Namespace> = (
  key: TKey<NS>,
  params?: TParams
) => string;
