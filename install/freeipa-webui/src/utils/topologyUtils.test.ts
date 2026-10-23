import { describe, expect, it } from "vitest";
import { topologySegmentsToEdges } from "./topologyUtils";
import { TopologySegment } from "./datatypes/globalDataTypes";

const segment = (
  suffixType: string,
  cn: string,
  left: string,
  right: string
): TopologySegment =>
  ({
    cn,
    suffixType,
    iparepltoposegmentleftnode: left,
    iparepltoposegmentrightnode: right,
  }) as TopologySegment;

describe("topologySegmentsToEdges", () => {
  // webui-parity.md A.16 #7: domain and ca segments between the same two
  // servers produced the same edge id
  it("gives domain and ca segments of the same servers distinct ids", () => {
    const edges = topologySegmentsToEdges([
      segment("domain", "a-to-b", "a.ipa.test", "b.ipa.test"),
      segment("ca", "a-to-b", "a.ipa.test", "b.ipa.test"),
    ]);
    expect(edges).toHaveLength(2);
    expect(new Set(edges.map((e) => e.id)).size).toBe(2);
    expect(edges[0]).toMatchObject({
      source: "node-a.ipa.test",
      target: "node-b.ipa.test",
      data: { suffixType: "domain" },
    });
  });

  it("drops exact duplicates", () => {
    const s = segment("domain", "x", "a", "b");
    expect(topologySegmentsToEdges([s, { ...s }])).toHaveLength(1);
  });
});
