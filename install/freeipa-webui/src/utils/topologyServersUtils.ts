/**
 * Data helpers of the "topology-servers" area: IPA servers, server roles,
 * IPA locations and the domain level (legacy topology.js).
 */

/** Status of a server role on one server (`server_role_find`). */
export type RoleStatus = "enabled" | "configured" | "hidden" | "absent";

export const ROLE_STATUSES: RoleStatus[] = [
  "enabled",
  "hidden",
  "configured",
  "absent",
];

/** IPA server (`server_find` / `server_show` entry). */
export interface TopologyServer {
  cn: string;
  ipamindomainlevel: string;
  ipamaxdomainlevel: string;
  iparepltopomanagedsuffix_topologysuffix: string[];
  /** Location name, "" when the server is in no location. */
  ipalocation_location: string;
  /** Service weight, "" when not set (the server then uses 100). */
  ipaserviceweight: string;
  enabled_role_servrole: string[];
}

/** One `server_role_find` entry. */
export interface ServerRoleEntry {
  role_servrole: string;
  server_server: string;
  status: RoleStatus;
}

/** A role with its best status over all servers (legacy search facet). */
export interface AggregatedRole {
  role_servrole: string;
  status: RoleStatus;
  /** Servers where the role is not absent. */
  servers: string[];
}

/** IPA location (`location_find` / `location_show`). */
export interface IpaLocation {
  idnsname: string;
  description: string;
  /** Servers in the location. */
  servers_server: string[];
  /** DNS servers that advertise the location. */
  dns_server: string[];
}

/** Server of a location (`location_show` output `servers`). */
export interface LocationServer {
  cn: string;
  ipaserviceweight: string;
  service_relative_weight: string;
  enabled_role_servrole: string[];
}

/** Topology related attributes of the IPA configuration (`config_show`). */
export interface ServerAttributes {
  caRenewalMaster: string;
  dnssecKeyMaster: string;
  pkinitServers: string[];
  caServers: string[];
  kraServers: string[];
  dnsServers: string[];
  ipaMasters: string[];
  hiddenServers: string[];
}

/** Message of a command result (`result.messages`), e.g. warnings. */
export interface RpcMessage {
  type: string;
  name: string;
  message: string;
  code?: number;
}

export const MAX_SERVICE_WEIGHT = 65535;
export const DEFAULT_SERVICE_WEIGHT = 100;

/** Plain string of a value that may be a DNS name object. */
export const dnsNameToString = (value: unknown): string => {
  if (value === undefined || value === null) return "";
  if (typeof value === "object" && "__dns_name__" in value) {
    return String((value as { __dns_name__: unknown }).__dns_name__);
  }
  return String(value);
};

/** First value of an IPA attribute (single values come as arrays). */
export const firstValue = (value: unknown): string => {
  if (Array.isArray(value)) {
    return value.length > 0 ? dnsNameToString(value[0]) : "";
  }
  return dnsNameToString(value);
};

/** All values of an IPA attribute as strings. */
export const allValues = (value: unknown): string[] => {
  if (value === undefined || value === null || value === "") return [];
  if (Array.isArray(value)) return value.map(dnsNameToString);
  return [dnsNameToString(value)];
};

export const apiToTopologyServer = (
  record: Record<string, unknown>
): TopologyServer => ({
  cn: firstValue(record.cn),
  ipamindomainlevel: firstValue(record.ipamindomainlevel),
  ipamaxdomainlevel: firstValue(record.ipamaxdomainlevel),
  iparepltopomanagedsuffix_topologysuffix: allValues(
    record.iparepltopomanagedsuffix_topologysuffix
  ),
  ipalocation_location: firstValue(record.ipalocation_location),
  ipaserviceweight: firstValue(record.ipaserviceweight),
  enabled_role_servrole: allValues(record.enabled_role_servrole),
});

const isRoleStatus = (value: unknown): value is RoleStatus =>
  typeof value === "string" &&
  (ROLE_STATUSES as string[]).includes(value as string);

export const apiToServerRoleEntry = (
  record: Record<string, unknown>
): ServerRoleEntry => {
  const status = firstValue(record.status);
  return {
    role_servrole: firstValue(record.role_servrole),
    server_server: firstValue(record.server_server),
    status: isRoleStatus(status) ? status : "absent",
  };
};

// Priority of the statuses when several servers have the same role: the
// legacy search facet shows the "best" one (absent < configured < enabled);
// hidden (added in IPA 4.8) ranks just below enabled.
const STATUS_PRIORITY: Record<RoleStatus, number> = {
  absent: 0,
  configured: 1,
  hidden: 2,
  enabled: 3,
};

/** One row per role, with the best status of any server (legacy order). */
export const aggregateRoles = (
  entries: ServerRoleEntry[]
): AggregatedRole[] => {
  const roles = new Map<string, AggregatedRole>();
  for (const entry of entries) {
    const current = roles.get(entry.role_servrole) ?? {
      role_servrole: entry.role_servrole,
      status: "absent" as RoleStatus,
      servers: [],
    };
    if (STATUS_PRIORITY[entry.status] >= STATUS_PRIORITY[current.status]) {
      current.status = entry.status;
    }
    if (
      entry.status !== "absent" &&
      !current.servers.includes(entry.server_server)
    ) {
      current.servers.push(entry.server_server);
    }
    roles.set(entry.role_servrole, current);
  }
  return Array.from(roles.values());
};

/**
 * Overall state of a server from its roles: "hidden" when any role is
 * hidden and none is enabled.
 */
export const serverStateOf = (
  roles: ServerRoleEntry[]
): { canHide: boolean; canUnhide: boolean; isHidden: boolean } => {
  const canHide = roles.some((r) => r.status === "enabled");
  const canUnhide = roles.some((r) => r.status === "hidden");
  return { canHide, canUnhide, isHidden: canUnhide && !canHide };
};

/**
 * Services installed on only one server while there are several servers
 * (legacy "Consider service replication" warning of the servers list).
 */
export const singleInstanceServices = (servers: TopologyServer[]): string[] => {
  if (servers.length <= 1) return [];
  const count = (role: string) =>
    servers.filter((s) => s.enabled_role_servrole.includes(role)).length;
  const result: string[] = [];
  if (count("CA server") === 1) result.push("CA");
  if (count("KRA server") === 1) result.push("KRA");
  return result;
};

export const apiToLocation = (
  record: Record<string, unknown>
): IpaLocation => ({
  idnsname: firstValue(record.idnsname),
  description: firstValue(record.description),
  servers_server: allValues(record.servers_server),
  dns_server: allValues(record.dns_server),
});

/** Servers of `location_show` (output `servers`), in the order of the entry. */
export const apiToLocationServers = (
  servers: Record<string, Record<string, unknown>> | undefined,
  order: string[]
): LocationServer[] => {
  if (!servers) return [];
  const names = [
    ...order.filter((name) => name in servers),
    ...Object.keys(servers).filter((name) => !order.includes(name)),
  ];
  return names.map((name) => {
    const record = servers[name];
    return {
      cn: firstValue(record.cn) || name,
      ipaserviceweight:
        firstValue(record.ipaserviceweight) || String(DEFAULT_SERVICE_WEIGHT),
      service_relative_weight: firstValue(record.service_relative_weight),
      enabled_role_servrole: allValues(record.enabled_role_servrole),
    };
  });
};

export const apiToServerAttributes = (
  record: Record<string, unknown>
): ServerAttributes => {
  const hidden = new Set<string>([
    ...allValues(record.ipa_master_hidden_server),
    ...allValues(record.ca_server_hidden_server),
    ...allValues(record.kra_server_hidden_server),
    ...allValues(record.dns_server_hidden_server),
  ]);
  return {
    caRenewalMaster: firstValue(record.ca_renewal_master_server),
    dnssecKeyMaster: firstValue(record.dnssec_key_master_server),
    pkinitServers: allValues(record.pkinit_server_server),
    caServers: allValues(record.ca_server_server),
    kraServers: allValues(record.kra_server_server),
    dnsServers: allValues(record.dns_server_server),
    ipaMasters: allValues(record.ipa_master_server),
    hiddenServers: Array.from(hidden),
  };
};

/**
 * Messages of a command result, without the VersionMissing note the server
 * adds to commands sent without API version.
 */
export const messagesOf = (result: unknown): RpcMessage[] => {
  const messages = (result as { messages?: unknown } | null | undefined)
    ?.messages;
  if (!Array.isArray(messages)) return [];
  return messages
    .filter(
      (m): m is Record<string, unknown> =>
        typeof m === "object" && m !== null && "message" in m
    )
    .filter((m) => m.name !== "VersionMissing")
    .map((m) => ({
      type: typeof m.type === "string" ? m.type : "info",
      name: typeof m.name === "string" ? m.name : "",
      message: String(m.message),
      code: typeof m.code === "number" ? m.code : undefined,
    }));
};

/** "" (= default) or a whole number between 0 and 65535. */
export const isValidServiceWeight = (value: string): boolean => {
  if (value === "") return true;
  if (!/^\d+$/.test(value)) return false;
  return Number(value) <= MAX_SERVICE_WEIGHT;
};
