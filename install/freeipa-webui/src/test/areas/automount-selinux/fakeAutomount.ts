/**
 * In-memory automount locations, maps and keys behind `mockIpaServer`
 * (answers shaped like FreeIPA 4.13, see API.txt).
 */
import { findOutput, RpcHandler, rpcError, showOutput } from "src/test/rpcMock";

interface FakeKey {
  key: string;
  info: string;
}

interface FakeMap {
  description?: string;
  keys: FakeKey[];
}

export interface FakeAutomount {
  locations: Record<string, Record<string, FakeMap>>;
}

export const RIGHTS = {
  automountmapname: "rscwo",
  automountkey: "rscwo",
  automountinformation: "rscwo",
  description: "rscwo",
  objectclass: "rscwo",
};

export const defaultAutomount = (): FakeAutomount => ({
  locations: {
    default: {
      "auto.master": {
        keys: [
          { key: "/-", info: "auto.direct" },
          { key: "/home", info: "auto.home" },
        ],
      },
      "auto.direct": { keys: [{ key: "/share", info: "nfs:/a" }] },
      "auto.home": {
        description: "homes",
        keys: [{ key: "*", info: "-rw nfs:/export/home/&" }],
      },
      "auto.misc": {
        keys: [{ key: "cd", info: "-fstype=iso9660 :/dev/cdrom" }],
      },
    },
  },
});

const keyDescription = (map: string, k: FakeKey) =>
  map === "auto.master" && k.key === "/-" ? `${k.key} ${k.info}` : k.key;

const keyEntry = (location: string, map: string, k: FakeKey) => ({
  automountkey: [k.key],
  automountinformation: [k.info],
  description: [keyDescription(map, k)],
  dn: `description=${keyDescription(map, k)},automountmapname=${map},cn=${location},cn=automount,dc=ipa,dc=test`,
});

const mapEntry = (location: string, name: string, map: FakeMap) => ({
  automountmapname: [name],
  ...(map.description ? { description: [map.description] } : {}),
  dn: `automountmapname=${name},cn=${location},cn=automount,dc=ipa,dc=test`,
});

const notFound = (what: string, name: string) =>
  rpcError(4001, "NotFound", `${name}: automount ${what} not found`);

/** Handlers for every automount command used by the UI. */
export const automountHandlers = (
  state: FakeAutomount
): Record<string, RpcHandler> => {
  const location = (cn: unknown) => state.locations[String(cn)];
  const findKey = (map: FakeMap, options: Record<string, unknown>) =>
    map.keys.find(
      (k) =>
        k.key === options.automountkey &&
        (options.automountinformation === undefined ||
          map.keys.filter((x) => x.key === k.key).length === 1 ||
          k.info === options.automountinformation)
    );

  return {
    automountlocation_find: ([criteria]) =>
      findOutput(
        Object.keys(state.locations)
          .filter((cn) => cn.includes(String(criteria ?? "")))
          .map((cn) => ({ cn: [cn] }))
      ),
    automountlocation_show: ([cn]) =>
      location(cn)
        ? showOutput(
            { cn: [cn], attributelevelrights: { cn: "rscwo" } },
            String(cn)
          )
        : notFound("location", String(cn)),
    automountlocation_add: ([cn]) => {
      if (location(cn)) {
        return rpcError(
          4002,
          "DuplicateEntry",
          `automount location with name "${cn}" already exists`
        );
      }
      state.locations[String(cn)] = {
        "auto.master": { keys: [{ key: "/-", info: "auto.direct" }] },
        "auto.direct": { keys: [] },
      };
      return showOutput({ cn: [cn] }, String(cn));
    },
    automountlocation_del: ([cn]) => {
      const name = String(Array.isArray(cn) ? cn[0] : cn);
      if (!location(name)) return notFound("location", name);
      delete state.locations[name];
      return { result: { failed: [] }, value: [name], summary: null };
    },
    automountlocation_tofiles: ([cn]) => {
      const loc = location(cn);
      if (!loc) return notFound("location", String(cn));
      const master = loc["auto.master"]?.keys ?? [];
      const maps = master.map((k) => keyEntry(String(cn), "auto.master", k));
      const keys: Record<string, unknown> = {};
      const connected = ["auto.master"];
      for (const k of master) {
        connected.push(k.info);
        const mapName = k.info.split(" ")[0];
        keys[k.info] = (loc[mapName]?.keys ?? []).map((x) =>
          keyEntry(String(cn), mapName, x)
        );
      }
      const orphans = Object.keys(loc).filter((m) => !connected.includes(m));
      return {
        result: {
          maps,
          keys,
          orphanmaps: orphans.map((m) => mapEntry(String(cn), m, loc[m])),
          orphankeys: orphans.map((m) =>
            loc[m].keys.map((x) => keyEntry(String(cn), m, x))
          ),
        },
      };
    },
    automountmap_find: ([cn, criteria]) => {
      const loc = location(cn);
      if (!loc) return notFound("location", String(cn));
      return findOutput(
        Object.entries(loc)
          .filter(([name]) => name.includes(String(criteria ?? "")))
          .map(([name, map]) => mapEntry(String(cn), name, map))
      );
    },
    automountmap_show: ([cn, name]) => {
      const map = location(cn)?.[String(name)];
      if (!map) return notFound("map", String(name));
      return showOutput(
        {
          ...mapEntry(String(cn), String(name), map),
          attributelevelrights: RIGHTS,
        },
        String(name)
      );
    },
    automountmap_add: ([cn, name], options) => {
      const loc = location(cn);
      if (!loc) return notFound("location", String(cn));
      loc[String(name)] = {
        description: options.description as string | undefined,
        keys: [],
      };
      return showOutput(mapEntry(String(cn), String(name), loc[String(name)]));
    },
    automountmap_add_indirect: ([cn, name], options) => {
      const loc = location(cn);
      if (!loc) return notFound("location", String(cn));
      const parent = String(options.parentmap ?? "auto.master");
      if (!loc[parent]) return notFound("map", parent);
      loc[String(name)] = {
        description: options.description as string | undefined,
        keys: [],
      };
      loc[parent].keys.push({
        key: String(options.key),
        info:
          parent === "auto.master"
            ? String(name)
            : `-fstype=autofs ldap:${name}`,
      });
      return showOutput(mapEntry(String(cn), String(name), loc[String(name)]));
    },
    automountmap_mod: ([cn, name], options) => {
      const map = location(cn)?.[String(name)];
      if (!map) return notFound("map", String(name));
      if ((map.description ?? "") === options.description) {
        return rpcError(
          4202,
          "EmptyModlist",
          "no modifications to be performed"
        );
      }
      map.description = (options.description as string) || undefined;
      return showOutput(mapEntry(String(cn), String(name), map));
    },
    automountmap_del: ([cn, names]) => {
      const loc = location(cn);
      const name = String(Array.isArray(names) ? names[0] : names);
      if (!loc?.[name]) return notFound("map", name);
      delete loc[name];
      return { result: { failed: [] }, value: [name], summary: null };
    },
    automountkey_find: ([cn, name, criteria]) => {
      const map = location(cn)?.[String(name)];
      if (!map) return notFound("map", String(name));
      return findOutput(
        map.keys
          .filter(
            (k) =>
              k.key.includes(String(criteria ?? "")) ||
              k.info.includes(String(criteria ?? ""))
          )
          .map((k) => keyEntry(String(cn), String(name), k))
      );
    },
    automountkey_show: ([cn, name], options) => {
      const map = location(cn)?.[String(name)];
      const k = map && findKey(map, options);
      if (!k) return notFound("key", String(options.automountkey));
      return showOutput(
        {
          ...keyEntry(String(cn), String(name), k),
          attributelevelrights: RIGHTS,
        },
        k.key
      );
    },
    automountkey_add: ([cn, name], options) => {
      const map = location(cn)?.[String(name)];
      if (!map) return notFound("map", String(name));
      if (map.keys.some((k) => k.key === options.automountkey)) {
        return rpcError(
          4002,
          "DuplicateEntry",
          `key named ${options.automountkey} already exists`
        );
      }
      const k = {
        key: String(options.automountkey),
        info: String(options.automountinformation),
      };
      map.keys.push(k);
      return showOutput(keyEntry(String(cn), String(name), k), k.key);
    },
    automountkey_mod: ([cn, name], options) => {
      const map = location(cn)?.[String(name)];
      const k = map && findKey(map, options);
      if (!k) return notFound("key", String(options.automountkey));
      if (k.info === options.newautomountinformation) {
        return rpcError(
          4202,
          "EmptyModlist",
          "no modifications to be performed"
        );
      }
      k.info = String(options.newautomountinformation);
      return showOutput(keyEntry(String(cn), String(name), k), k.key);
    },
    automountkey_del: ([cn, name], options) => {
      const map = location(cn)?.[String(name)];
      const k = map && findKey(map, options);
      if (!map || !k) return notFound("key", String(options.automountkey));
      map.keys = map.keys.filter((x) => x !== k);
      return { result: { failed: [] }, value: [k.key], summary: null };
    },
  };
};
