// type-only: keeps @patternfly/react-topology out of chunks that only need this helper
import type { EdgeModel, EdgeStyle } from "@patternfly/react-topology";
import { TopologySuffix, TopologySegment } from "./datatypes/globalDataTypes";
import { convertApiObj } from "./ipaObjectUtils";

// Topology suffix simple values
const topologySuffixSimpleValues = new Set([
  "cn",
  "iparepltopoconfroot",
  "pkeyOnly",
  "version",
]);
const topologySuffixDateValues = new Set([]);

export function apiToTopologySuffix(
  apiRecord: Record<string, unknown>
): TopologySuffix {
  const converted = convertApiObj(
    apiRecord,
    topologySuffixSimpleValues,
    topologySuffixDateValues
  ) as Partial<TopologySuffix>;
  return partialTopologySuffixToTopologySuffix(converted);
}

export function partialTopologySuffixToTopologySuffix(
  partialTopologySuffix: Partial<TopologySuffix>
): TopologySuffix {
  return { ...createEmptyTopologySuffix(), ...partialTopologySuffix };
}

function createEmptyTopologySuffix(): TopologySuffix {
  return {
    cn: "",
    iparepltopoconfroot: "",
    dn: "",
  };
}

export function createEmptyTopologySegment(): TopologySegment {
  return {
    cn: "",
    iparepltoposegmentleftnode: "",
    iparepltoposegmentrightnode: "",
    iparepltoposegmentdirection: "both",
    nsds5replicastripattrs: "",
    nsds5replicatedattributelist: "",
    nsds5replicatedattributelisttotal: "",
    nsds5replicatimeout: 0,
    nsds5replicaenabled: "on",
    suffixType: "",
  };
}

/**
 * Edges of the graph: one per segment. Two servers usually share a segment
 * in the "domain" AND in the "ca" suffix, so the edge id must contain the
 * suffix and the segment name (unique per suffix), not only the two nodes.
 */
export const topologySegmentsToEdges = (
  segments: TopologySegment[]
): EdgeModel[] => {
  const seen = new Set<string>();
  return segments
    .map((segment) => ({
      id: `edge-${segment.suffixType}-${segment.cn}-${segment.iparepltoposegmentleftnode}-${segment.iparepltoposegmentrightnode}`,
      type: "edge",
      source: `node-${segment.iparepltoposegmentleftnode}`,
      target: `node-${segment.iparepltoposegmentrightnode}`,
      edgeStyle: "default" as EdgeStyle,
      data: { suffixType: segment.suffixType },
    }))
    .filter((edge) => {
      if (seen.has(edge.id)) return false;
      seen.add(edge.id);
      return true;
    });
};
