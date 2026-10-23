/**
 * Automount locations, maps and keys (legacy automount.js): data types,
 * conversions, URLs and the file view of `automountlocation_tofiles`.
 */

/** Effective rights of an entry (`attributelevelrights` of `_show --rights`). */
export type IpaRights = Record<string, string>;

export interface AutomountLocationDetails {
  cn: string;
  rights: IpaRights;
}

export interface AutomountMap {
  automountmapname: string;
  description: string;
  rights: IpaRights;
}

/**
 * An automount key. Keys are only unique together with their mount
 * information (e.g. several `/-` keys in auto.master), so commands always
 * pass both (legacy `key_details_facet`, `key_search_facet`).
 */
export interface AutomountKey {
  automountkey: string;
  automountinformation: string;
  /** RDN value on the server, unique within the map. */
  description: string;
  rights: IpaRights;
}

export type AutomountMapType = "direct" | "indirect";

/** First value of an IPA attribute (`["x"]` or `"x"`), "" if missing. */
export const firstString = (value: unknown): string => {
  if (Array.isArray(value)) {
    return value.length > 0 && value[0] !== null && value[0] !== undefined
      ? String(value[0])
      : "";
  }
  if (value === undefined || value === null) return "";
  return String(value);
};

const rightsOf = (record: Record<string, unknown>): IpaRights => {
  const rights = record.attributelevelrights;
  return rights && typeof rights === "object" ? (rights as IpaRights) : {};
};

/**
 * Write access to an attribute according to the entry's rights. Without
 * rights information the attribute is assumed writable (the server decides).
 */
export const canWrite = (rights: IpaRights, attribute: string): boolean => {
  if (Object.keys(rights).length === 0) return true;
  const value = rights[attribute];
  if (value === undefined) {
    // legacy w_if_no_aci: writable object class means writable attribute
    return (rights.objectclass ?? "").includes("w");
  }
  return value.includes("w");
};

export const apiToAutomountLocationDetails = (
  record: Record<string, unknown>
): AutomountLocationDetails => ({
  cn: firstString(record.cn),
  rights: rightsOf(record),
});

export const apiToAutomountMap = (
  record: Record<string, unknown>
): AutomountMap => ({
  automountmapname: firstString(record.automountmapname),
  description: firstString(record.description),
  rights: rightsOf(record),
});

export const apiToAutomountKey = (
  record: Record<string, unknown>
): AutomountKey => {
  const automountkey = firstString(record.automountkey);
  return {
    automountkey,
    automountinformation: firstString(record.automountinformation),
    description: firstString(record.description) || automountkey,
    rights: rightsOf(record),
  };
};

/** Sort by name, case-insensitive (the server returns LDAP order). */
export const sortByName = <T>(items: T[], name: (item: T) => string): T[] =>
  [...items].sort((a, b) =>
    name(a).localeCompare(name(b), undefined, { sensitivity: "base" })
  );

// URLs (keep the top-level path equal to the menu path)
const LOCATIONS_PATH = "/automount-locations";

export const locationUrl = (location: string, tab?: "settings" | "export") =>
  `${LOCATIONS_PATH}/${encodeURIComponent(location)}` + (tab ? "/" + tab : "");

export const mapUrl = (location: string, map: string, tab?: "settings") =>
  `${locationUrl(location)}/maps/${encodeURIComponent(map)}` +
  (tab ? "/" + tab : "");

/**
 * Key details. Key and mount information are query parameters: keys often
 * contain "/" (`/-`, `/share`), which Apache rejects encoded in a path.
 */
export const keyUrl = (
  location: string,
  map: string,
  key: string,
  info: string
) => {
  const params = new URLSearchParams({ key, info });
  return `${mapUrl(location, map)}/key?${params.toString()}`;
};

/** One file of the `automountlocation_tofiles` output. */
export interface AutomountFile {
  /** e.g. "/etc/auto.master" */
  path: string;
  /** "key<TAB>mount information" lines */
  lines: string[];
}

export interface AutomountFiles {
  /** auto.master and the maps it references */
  files: AutomountFile[];
  /** maps not connected to auto.master */
  orphans: AutomountFile[];
}

interface ToFilesEntry {
  automountkey?: unknown;
  automountinformation?: unknown;
  automountmapname?: unknown;
  dn?: unknown;
}

const keyLine = (entry: ToFilesEntry) =>
  `${firstString(entry.automountkey)}\t${firstString(entry.automountinformation)}`;

const asEntries = (value: unknown): ToFilesEntry[] =>
  Array.isArray(value) ? (value as ToFilesEntry[]) : [];

/** Map name in the DN of a key ("description=x,automountmapname=auto.y,cn=..."). */
const mapOfKeyDn = (dn: unknown): string | undefined => {
  const match = /(?:^|,)automountmapname=((?:\\.|[^,\\])*)/i.exec(
    firstString(dn)
  );
  return match ? match[1].replace(/\\(.)/g, "$1") : undefined;
};

/**
 * The files of `automountlocation_tofiles`, laid out like the
 * `ipa automountlocation-tofiles` command line output.
 */
export const toAutomountFiles = (
  result: Record<string, unknown> | undefined
): AutomountFiles => {
  const maps = asEntries(result?.maps);
  const keys = (result?.keys ?? {}) as Record<string, unknown>;
  const orphanMaps = asEntries(result?.orphanmaps);
  const orphanKeys = Array.isArray(result?.orphankeys)
    ? (result?.orphankeys as unknown[]).map(asEntries)
    : [];

  const master: AutomountFile = {
    path: "/etc/auto.master",
    lines: maps.map((m) => {
      const info = firstString(m.automountinformation);
      return info.startsWith("-")
        ? `${firstString(m.automountkey)}\t${info}`
        : `${firstString(m.automountkey)}\t/etc/${info}`;
    }),
  };
  const files: AutomountFile[] = [master];
  for (const m of maps) {
    const info = firstString(m.automountinformation);
    if (info.startsWith("-")) continue;
    files.push({
      path: `/etc/${info}`,
      lines: asEntries(keys[info]).map(keyLine),
    });
  }

  const orphans = orphanMaps.map((m) => {
    const name = firstString(m.automountmapname);
    const lines = orphanKeys
      .flat()
      .filter((k) => mapOfKeyDn(k.dn) === name)
      .map(keyLine);
    return { path: `/etc/${name}`, lines };
  });

  return { files, orphans };
};

/** Plain text of a file list (for copy and download). */
export const automountFilesText = (
  files: AutomountFiles,
  orphanHeading: string
): string => {
  const block = (f: AutomountFile) => [`${f.path}:`, ...f.lines].join("\n");
  const parts = [
    files.files.map(block).join("\n---------------------------\n"),
  ];
  parts.push("", orphanHeading);
  for (const f of files.orphans) {
    parts.push("---------------------------", block(f));
  }
  return parts.join("\n") + "\n";
};
