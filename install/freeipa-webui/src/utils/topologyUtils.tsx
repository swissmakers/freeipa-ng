/**
 * Topology suffixes, segments and the topology graph: data conversion and
 * graph model helpers (area "topology-replication", legacy topology.js and
 * topology_graph.js).
 */
import { TopologySuffix } from "./datatypes/globalDataTypes";

/** `iparepltoposegmentdirection` (API.txt: both, left-right, right-left). */
export type TopologySegmentDirection = "both" | "left-right" | "right-left";

export const TOPOLOGY_DIRECTIONS: TopologySegmentDirection[] = [
  "both",
  "left-right",
  "right-left",
];

/**
 * A topology segment as shown by the UI. Single-valued attributes are plain
 * strings ("" when unset), `suffix` is the parent topology suffix.
 */
export interface TopologySegmentData {
  suffix: string;
  cn: string;
  iparepltoposegmentleftnode: string;
  iparepltoposegmentrightnode: string;
  iparepltoposegmentdirection: TopologySegmentDirection;
  nsds5replicaenabled: string;
  nsds5replicatimeout: string;
  nsds5replicastripattrs: string;
  nsds5replicatedattributelist: string;
  nsds5replicatedattributelisttotal: string;
}

/** Replication attributes that `topologysegment_add/mod` accept. */
export const SEGMENT_REPLICATION_ATTRS = [
  "nsds5replicatimeout",
  "nsds5replicastripattrs",
  "nsds5replicatedattributelist",
  "nsds5replicatedattributelisttotal",
] as const;
export type SegmentReplicationAttr = (typeof SEGMENT_REPLICATION_ATTRS)[number];

/** An IPA server (topology node) and the suffixes it manages. */
export interface TopologyServer {
  cn: string;
  suffixes: string[];
}

/** `attributelevelrights` of an entry (`rights: true`). */
export type AttributeRights = Record<string, string>;

/** Result of `topologysuffix_verify` for one suffix. */
export interface TopologyVerifyResult {
  suffix: string;
  inOrder: boolean;
  /** Servers that cannot reach some other servers. */
  connectErrors: { server: string; unreachable: string[] }[];
  /** Recommended maximum number of agreements per server. */
  maxAgreements: number;
  /** Servers with more agreements than recommended. */
  maxAgreementsErrors: { server: string; replicas: string[] }[];
  /** The command failed (e.g. insufficient domain level). */
  error?: string;
}

/** Minimal domain level of a managed topology (legacy `required_domain_level`). */
export const TOPOLOGY_REQUIRED_DOMAIN_LEVEL = 1;

// API values are lists of strings: take the first value
const first = (value: unknown): string => {
  if (Array.isArray(value)) {
    return value.length > 0 ? String(value[0]) : "";
  }
  if (value === null || value === undefined) return "";
  return String(value);
};

const list = (value: unknown): string[] => {
  if (Array.isArray(value)) return value.map((v) => String(v));
  if (value === null || value === undefined || value === "") return [];
  return [String(value)];
};

const isDirection = (value: string): value is TopologySegmentDirection =>
  (TOPOLOGY_DIRECTIONS as string[]).includes(value);

export function apiToTopologySuffix(
  apiRecord: Record<string, unknown>
): TopologySuffix {
  return {
    cn: first(apiRecord.cn),
    iparepltopoconfroot: first(apiRecord.iparepltopoconfroot),
    dn: first(apiRecord.dn),
  };
}

export function apiToTopologySegment(
  apiRecord: Record<string, unknown>,
  suffix: string
): TopologySegmentData {
  const direction = first(apiRecord.iparepltoposegmentdirection);
  return {
    suffix,
    cn: first(apiRecord.cn),
    iparepltoposegmentleftnode: first(apiRecord.iparepltoposegmentleftnode),
    iparepltoposegmentrightnode: first(apiRecord.iparepltoposegmentrightnode),
    iparepltoposegmentdirection: isDirection(direction) ? direction : "both",
    nsds5replicaenabled: first(apiRecord.nsds5replicaenabled),
    nsds5replicatimeout: first(apiRecord.nsds5replicatimeout),
    nsds5replicastripattrs: first(apiRecord.nsds5replicastripattrs),
    nsds5replicatedattributelist: first(apiRecord.nsds5replicatedattributelist),
    nsds5replicatedattributelisttotal: first(
      apiRecord.nsds5replicatedattributelisttotal
    ),
  };
}

export function apiToTopologyServer(
  apiRecord: Record<string, unknown>
): TopologyServer {
  return {
    cn: first(apiRecord.cn),
    suffixes: list(apiRecord.iparepltopomanagedsuffix_topologysuffix),
  };
}

export function apiToVerifyResult(
  suffix: string,
  apiResult: Record<string, unknown> | undefined
): TopologyVerifyResult {
  const connectErrors = Array.isArray(apiResult?.connect_errors)
    ? (apiResult.connect_errors as unknown[][])
    : [];
  const maxErrors = Array.isArray(apiResult?.max_agmts_errors)
    ? (apiResult.max_agmts_errors as unknown[][])
    : [];
  return {
    suffix,
    inOrder: apiResult?.in_order === true,
    // (server, visited, not visited), see ipaserver/topology.py
    connectErrors: connectErrors.map((err) => ({
      server: first(err[0]),
      unreachable: list(err[2]),
    })),
    maxAgreements: Number(apiResult?.max_agmts ?? 0),
    // (server, suppliers)
    maxAgreementsErrors: maxErrors.map((err) => ({
      server: first(err[0]),
      replicas: list(err[1]),
    })),
  };
}

/**
 * Whether the logged-in user may write an attribute: `attributelevelrights`
 * contain "w" for it; attributes without own rights follow the object class
 * (legacy `w_if_no_aci`). Without rights the server decides.
 */
export const canWriteAttribute = (
  rights: AttributeRights | undefined,
  attribute: string
): boolean => {
  if (!rights) return true;
  const own = rights[attribute];
  if (own !== undefined) return own.includes("w");
  return (rights.objectclass ?? "").includes("w");
};

/** Unique key of a segment (segment names are unique per suffix). */
export const segmentKey = (segment: { suffix: string; cn: string }) =>
  `${segment.suffix}/${segment.cn}`;

/**
 * Longest common DNS domain of the server names, legacy
 * `_find_common_domain`: "" for fewer than two servers.
 *   ["a.ipa.example.com", "b.ipa.example.com"] -> "ipa.example.com"
 */
export const findCommonDomain = (names: string[]): string => {
  if (names.length < 2) return "";
  let common: string[] | null = null;
  for (const name of names) {
    const labels = name.split(".").reverse();
    if (common === null) {
      common = labels;
      continue;
    }
    let i = 0;
    while (i < common.length && labels[i] === common[i]) i++;
    common = common.slice(0, i);
  }
  return (common ?? []).reverse().join(".");
};

/** Caption of a node: its name without the common domain. */
export const nodeCaption = (name: string, commonDomain: string): string =>
  commonDomain && name.endsWith("." + commonDomain)
    ? name.substring(0, name.length - commonDomain.length - 1)
    : name;

/** Number of distinct suffix colours (`ipa-topology-suffix-<n>` classes). */
export const SUFFIX_COLOR_COUNT = 6;

/**
 * Colour index of every suffix: "ca" and "domain" always get the same
 * colours (legacy: ca blue, domain orange), other suffixes the next ones.
 */
export const suffixColorIndexes = (
  suffixes: string[]
): Record<string, number> => {
  const fixed: Record<string, number> = { ca: 0, domain: 1 };
  const result: Record<string, number> = {};
  let next = 2;
  [...suffixes].sort().forEach((suffix) => {
    if (fixed[suffix] !== undefined) {
      result[suffix] = fixed[suffix];
    } else {
      result[suffix] = next % SUFFIX_COLOR_COUNT;
      next++;
    }
  });
  return result;
};

export const nodeId = (server: string) => `node-${server}`;
/** Edge id: suffix + segment name (unique), never only the two nodes. */
export const edgeId = (segment: { suffix: string; cn: string }) =>
  `edge-${segment.suffix}-${segment.cn}`;

export interface TopologyGraphNode {
  id: string;
  server: string;
  caption: string;
  suffixes: string[];
}

export interface TopologyGraphEdge {
  id: string;
  source: string;
  target: string;
  segment: TopologySegmentData;
  colorIndex: number;
  /** Arrow at the left node / at the right node (replication direction). */
  arrowAtSource: boolean;
  arrowAtTarget: boolean;
  /**
   * Curvature of the edge: 0 for a single segment between two servers,
   * symmetric values (-0.5, 0.5, ...) for several segments (domain + ca).
   */
  curve: number;
}

export interface TopologyGraphModel {
  nodes: TopologyGraphNode[];
  edges: TopologyGraphEdge[];
  /** Common DNS domain of all servers (shown in the title). */
  commonDomain: string;
  /** Segments whose nodes are not IPA servers (not drawn, legacy logs them). */
  danglingSegments: TopologySegmentData[];
}

/**
 * Nodes and edges of the topology graph (legacy `_transform_data`). Only
 * segments of the given suffixes are drawn (suffix filter).
 */
export const buildTopologyGraph = (
  servers: TopologyServer[],
  segments: TopologySegmentData[],
  colorIndexes: Record<string, number>,
  shownSuffixes?: string[]
): TopologyGraphModel => {
  const names = servers.map((s) => s.cn);
  const known = new Set(names);
  const commonDomain = findCommonDomain(names);

  const nodes: TopologyGraphNode[] = servers.map((server) => ({
    id: nodeId(server.cn),
    server: server.cn,
    caption: nodeCaption(server.cn, commonDomain),
    suffixes: server.suffixes,
  }));

  const shown = segments.filter(
    (s) => !shownSuffixes || shownSuffixes.includes(s.suffix)
  );
  const danglingSegments = shown.filter(
    (s) =>
      !known.has(s.iparepltoposegmentleftnode) ||
      !known.has(s.iparepltoposegmentrightnode)
  );
  // one edge per segment (suffix + name)
  const drawnIds = new Set<string>();
  const drawn = shown.filter((s) => {
    if (danglingSegments.includes(s) || drawnIds.has(edgeId(s))) return false;
    drawnIds.add(edgeId(s));
    return true;
  });

  // Segments between the same two servers (in any direction) are drawn as
  // curves next to each other
  const pairKey = (s: TopologySegmentData) =>
    [s.iparepltoposegmentleftnode, s.iparepltoposegmentrightnode]
      .sort()
      .join("|");
  const byPair = new Map<string, TopologySegmentData[]>();
  drawn.forEach((s) => {
    const key = pairKey(s);
    byPair.set(key, [...(byPair.get(key) ?? []), s]);
  });

  const edges: TopologyGraphEdge[] = drawn.map((segment) => {
    const siblings = [...(byPair.get(pairKey(segment)) ?? [segment])].sort(
      (a, b) => a.suffix.localeCompare(b.suffix) || a.cn.localeCompare(b.cn)
    );
    const index = siblings.indexOf(segment);
    // Siblings may point in opposite directions (a->b, b->a): the curve is
    // relative to the edge direction, so flip it for "reversed" edges
    const reversed =
      segment.iparepltoposegmentleftnode > segment.iparepltoposegmentrightnode;
    const offset = siblings.length > 1 ? index - (siblings.length - 1) / 2 : 0;
    const direction = segment.iparepltoposegmentdirection;
    return {
      id: edgeId(segment),
      source: nodeId(segment.iparepltoposegmentleftnode),
      target: nodeId(segment.iparepltoposegmentrightnode),
      segment,
      colorIndex: colorIndexes[segment.suffix] ?? 0,
      arrowAtSource: direction !== "left-right",
      arrowAtTarget: direction !== "right-left",
      curve: offset !== 0 && reversed ? -offset : offset,
    };
  });

  return { nodes, edges, commonDomain, danglingSegments };
};

/** What dragging from one server to another in the graph does. */
export type TopologyConnectAction =
  | { action: "select"; edgeId: string }
  | { action: "add"; left: string; right: string; suffix: string }
  | { action: "choose"; suffixes: string[] }
  | { action: "none" };

/**
 * Legacy "add-agreement": a segment between `left` and `right` in a suffix
 * both servers manage. With several common suffixes the user chooses one
 * (`suffix` undefined -> "choose"); an existing segment of the suffix is
 * selected instead of adding a second one.
 */
export const resolveConnect = (
  model: TopologyGraphModel,
  connectSuffixes: string[],
  left: TopologyGraphNode,
  right: TopologyGraphNode,
  suffix?: string
): TopologyConnectAction => {
  if (left.id === right.id) return { action: "none" };
  const common = connectSuffixes.filter(
    (s) => left.suffixes.includes(s) && right.suffixes.includes(s)
  );
  const chosen = suffix ?? (common.length === 1 ? common[0] : undefined);
  if (chosen === undefined) {
    return common.length > 1
      ? { action: "choose", suffixes: common }
      : { action: "none" };
  }
  const existing = model.edges.find(
    (e) =>
      e.segment.suffix === chosen &&
      ((e.source === left.id && e.target === right.id) ||
        (e.source === right.id && e.target === left.id))
  );
  if (existing) return { action: "select", edgeId: existing.id };
  return {
    action: "add",
    left: left.server,
    right: right.server,
    suffix: chosen,
  };
};

/** Top-left position of a node in the graph. */
export type TopologyNodePosition = { x: number; y: number };

/**
 * Deterministic start positions of the graph: the servers (sorted by name)
 * on a circle, `size` is the node diameter. Positions the user dragged are
 * kept in the browser and win over these.
 */
export const circleLayout = (
  servers: string[],
  size: number
): Record<string, TopologyNodePosition> => {
  const sorted = [...servers].sort((a, b) => a.localeCompare(b));
  const n = sorted.length;
  // enough room for a node and its label between two neighbours
  const radius = n <= 1 ? 0 : Math.max(160, (n * (size + 90)) / (2 * Math.PI));
  return Object.fromEntries(
    sorted.map((server, i) => {
      const angle = (2 * Math.PI * i) / Math.max(n, 1) - Math.PI / 2;
      return [
        server,
        {
          x: Math.round(radius * Math.cos(angle) - size / 2),
          y: Math.round(radius * Math.sin(angle) - size / 2),
        },
      ];
    })
  );
};
