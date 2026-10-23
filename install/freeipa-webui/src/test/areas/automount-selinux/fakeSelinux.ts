/**
 * In-memory SELinux user maps behind `mockIpaServer`, with the server rules
 * seen on FreeIPA 4.13: an HBAC rule and local members are mutually
 * exclusive, members cannot be added while the category is "all".
 */
import { findOutput, RpcHandler, rpcError, showOutput } from "src/test/rpcMock";

export type FakeSelinuxMap = Record<string, unknown> & { cn: string[] };

export interface FakeSelinux {
  maps: Record<string, FakeSelinuxMap>;
  users: string[];
  groups: string[];
  hosts: string[];
  hostgroups: string[];
  hbacrules: string[];
}

export const SELINUX_RIGHTS = {
  cn: "rscwo",
  description: "rscwo",
  ipaselinuxuser: "rscwo",
  seealso: "rscwo",
  usercategory: "rscwo",
  hostcategory: "rscwo",
  memberuser: "rscwo",
  memberhost: "rscwo",
  ipaenabledflag: "rscwo",
};

export const defaultSelinux = (): FakeSelinux => ({
  maps: {
    map1: {
      cn: ["map1"],
      description: ["staff mapping"],
      ipaselinuxuser: ["staff_u:s0-s0:c0.c1023"],
      ipaenabledflag: [true],
      memberuser_user: ["alice"],
      memberuser_group: ["admins"],
      hostcategory: ["all"],
    },
    map2: {
      cn: ["map2"],
      ipaselinuxuser: ["xguest_u:s0"],
      ipaenabledflag: [false],
      seealso: "allow_all",
    },
  },
  users: ["admin", "alice", "bob"],
  groups: ["admins", "editors", "ipausers"],
  hosts: ["web.ipa.test", "db.ipa.test"],
  hostgroups: ["webservers"],
  hbacrules: ["allow_all", "allow_systemd-user"],
});

const MEMBERS = {
  user: ["memberuser", "memberuser_user", "usercategory", "users"],
  group: ["memberuser", "memberuser_group", "usercategory", "users"],
  host: ["memberhost", "memberhost_host", "hostcategory", "hosts"],
  hostgroup: ["memberhost", "memberhost_hostgroup", "hostcategory", "hosts"],
} as const;

const list = (value: unknown): string[] =>
  Array.isArray(value) ? (value as string[]) : [];

export const selinuxHandlers = (
  state: FakeSelinux
): Record<string, RpcHandler> => {
  const get = (cn: unknown) => state.maps[String(cn)];
  const notFound = (cn: unknown) =>
    rpcError(4001, "NotFound", `${cn}: SELinux User Map rule not found`);
  const hasMembers = (map: FakeSelinuxMap) =>
    Object.values(MEMBERS).some(([, attr]) => list(map[attr]).length > 0);

  const changeMembers =
    (
      action: "add" | "remove",
      types: ("user" | "group" | "host" | "hostgroup")[]
    ) =>
    ([cn]: unknown[], options: Record<string, unknown>) => {
      const map = get(cn);
      if (!map) return notFound(cn);
      const failed: Record<string, Record<string, unknown[]>> = {};
      let completed = 0;
      for (const type of types) {
        const [group, attr, category, label] = MEMBERS[type];
        failed[group] = failed[group] ?? {};
        failed[group][type] = [];
        const names = list(options[type]);
        if (names.length === 0) continue;
        if (action === "add") {
          if (list(map[category])[0] === "all") {
            return rpcError(
              4303,
              "MutuallyExclusiveError",
              `${label} cannot be added when ${label.slice(0, -1)} category='all'`
            );
          }
          if (map.seealso) {
            return rpcError(
              4303,
              "MutuallyExclusiveError",
              "HBAC rule and local members cannot both be set"
            );
          }
        }
        const known = {
          user: state.users,
          group: state.groups,
          host: state.hosts,
          hostgroup: state.hostgroups,
        }[type];
        const current = list(map[attr]);
        for (const name of names) {
          if (action === "add") {
            if (!known.includes(name)) {
              failed[group][type].push([name, "no such entry"]);
            } else if (current.includes(name)) {
              failed[group][type].push([
                name,
                "This entry is already a member",
              ]);
            } else {
              current.push(name);
              completed++;
            }
          } else if (current.includes(name)) {
            current.splice(current.indexOf(name), 1);
            completed++;
          } else {
            failed[group][type].push([name, "This entry is not a member"]);
          }
        }
        if (current.length > 0) map[attr] = current;
        else delete map[attr];
      }
      return { completed, failed, result: { ...map } };
    };

  const finder =
    (names: () => string[], attribute: string) =>
    ([criteria]: unknown[]) =>
      findOutput(
        names()
          .filter((n) => n.includes(String(criteria ?? "")))
          .map((n) => ({ [attribute]: [n] }))
      );

  return {
    selinuxusermap_find: ([criteria]) =>
      findOutput(
        Object.keys(state.maps)
          .filter((cn) => cn.includes(String(criteria ?? "")))
          .map((cn) => ({ cn: [cn] }))
      ),
    selinuxusermap_show: ([cn], options) => {
      const map = get(cn);
      if (!map) return notFound(cn);
      return showOutput(
        options.rights
          ? { ...map, attributelevelrights: SELINUX_RIGHTS }
          : { ...map },
        String(cn)
      );
    },
    selinuxusermap_add: ([cn], options) => {
      if (get(cn)) {
        return rpcError(
          4002,
          "DuplicateEntry",
          `SELinux User Map rule with name "${cn}" already exists`
        );
      }
      state.maps[String(cn)] = {
        cn: [String(cn)],
        ipaselinuxuser: [String(options.ipaselinuxuser)],
        ipaenabledflag: [true],
      };
      return showOutput(state.maps[String(cn)], String(cn));
    },
    selinuxusermap_mod: ([cn], options) => {
      const map = get(cn);
      if (!map) return notFound(cn);
      // like the server: the resulting entry may not have both an HBAC rule
      // and categories/members
      const isSet = (key: string) =>
        key in options
          ? options[key] !== "" && options[key] !== null
          : map[key] !== undefined;
      if (
        isSet("seealso") &&
        (isSet("usercategory") || isSet("hostcategory") || hasMembers(map))
      ) {
        return rpcError(
          4303,
          "MutuallyExclusiveError",
          "HBAC rule and local members cannot both be set"
        );
      }
      if (
        typeof options.seealso === "string" &&
        options.seealso !== "" &&
        !state.hbacrules.includes(options.seealso)
      ) {
        return rpcError(
          4001,
          "NotFound",
          `HBAC rule ${options.seealso} not found`
        );
      }
      for (const key of [
        "description",
        "ipaselinuxuser",
        "usercategory",
        "hostcategory",
        "seealso",
      ]) {
        if (!(key in options)) continue;
        const value = options[key];
        if (value === "" || value === null) delete map[key];
        else map[key] = key === "seealso" ? value : [value];
      }
      return showOutput({ ...map }, String(cn));
    },
    selinuxusermap_del: ([cn]) => {
      const name = String(Array.isArray(cn) ? cn[0] : cn);
      if (!get(name)) return notFound(name);
      delete state.maps[name];
      return { result: { failed: [] }, value: [name], summary: null };
    },
    selinuxusermap_enable: ([cn]) => {
      const map = get(cn);
      if (!map) return notFound(cn);
      map.ipaenabledflag = [true];
      return { result: true, value: String(cn), summary: null };
    },
    selinuxusermap_disable: ([cn]) => {
      const map = get(cn);
      if (!map) return notFound(cn);
      map.ipaenabledflag = [false];
      return { result: true, value: String(cn), summary: null };
    },
    selinuxusermap_add_user: changeMembers("add", ["user", "group"]),
    selinuxusermap_remove_user: changeMembers("remove", ["user", "group"]),
    selinuxusermap_add_host: changeMembers("add", ["host", "hostgroup"]),
    selinuxusermap_remove_host: changeMembers("remove", ["host", "hostgroup"]),
    user_find: finder(() => state.users, "uid"),
    group_find: finder(() => state.groups, "cn"),
    host_find: finder(() => state.hosts, "fqdn"),
    hostgroup_find: finder(() => state.hostgroups, "cn"),
    hbacrule_find: finder(() => state.hbacrules, "cn"),
  };
};
