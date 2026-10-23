import { describe, expect, it } from "vitest";
import {
  apiToTopologySegment,
  apiToTopologyServer,
  apiToVerifyResult,
  buildTopologyGraph,
  canWriteAttribute,
  circleLayout,
  findCommonDomain,
  nodeCaption,
  resolveConnect,
  suffixColorIndexes,
  TopologySegmentData,
} from "./topologyUtils";

const segment = (
  suffix: string,
  cn: string,
  left: string,
  right: string,
  direction: TopologySegmentData["iparepltoposegmentdirection"] = "both"
): TopologySegmentData => ({
  suffix,
  cn,
  iparepltoposegmentleftnode: left,
  iparepltoposegmentrightnode: right,
  iparepltoposegmentdirection: direction,
  nsds5replicaenabled: "",
  nsds5replicatimeout: "",
  nsds5replicastripattrs: "",
  nsds5replicatedattributelist: "",
  nsds5replicatedattributelisttotal: "",
});

const servers = [
  { cn: "a.ipa.test", suffixes: ["domain", "ca"] },
  { cn: "b.ipa.test", suffixes: ["domain", "ca"] },
  { cn: "c.ipa.test", suffixes: ["domain"] },
];
const colors = suffixColorIndexes(["ca", "domain"]);

describe("topology graph model", () => {
  // webui-parity.md A.16 #7: domain and ca segments between the same two
  // servers produced the same edge id
  it("gives domain and ca segments of the same servers distinct ids", () => {
    const { edges } = buildTopologyGraph(
      servers,
      [
        segment("domain", "a-to-b", "a.ipa.test", "b.ipa.test"),
        segment("ca", "a-to-b", "a.ipa.test", "b.ipa.test"),
      ],
      colors
    );
    expect(edges).toHaveLength(2);
    expect(new Set(edges.map((e) => e.id)).size).toBe(2);
    expect(edges[0]).toMatchObject({
      id: "edge-domain-a-to-b",
      source: "node-a.ipa.test",
      target: "node-b.ipa.test",
    });
    // drawn as two curves on opposite sides
    expect(edges.map((e) => e.curve).sort()).toEqual([-0.5, 0.5]);
  });

  it("curves opposite segments between the same servers apart", () => {
    const { edges } = buildTopologyGraph(
      servers,
      [
        segment("domain", "a-to-b", "a.ipa.test", "b.ipa.test"),
        segment("ca", "b-to-a", "b.ipa.test", "a.ipa.test"),
      ],
      colors
    );
    // the second edge points the other way: same sign = opposite sides
    expect(edges[0].curve).toBe(edges[1].curve);
    expect(edges[0].curve).not.toBe(0);
  });

  it("draws a single segment straight and drops exact duplicates", () => {
    const s = segment("domain", "x", "a.ipa.test", "c.ipa.test");
    const { edges } = buildTopologyGraph(servers, [s, { ...s }], colors);
    expect(edges).toHaveLength(1);
    expect(edges[0].curve).toBe(0);
  });

  it("sets the arrows from the direction", () => {
    const { edges } = buildTopologyGraph(
      servers,
      [
        segment("domain", "both", "a.ipa.test", "b.ipa.test", "both"),
        segment("domain", "lr", "a.ipa.test", "c.ipa.test", "left-right"),
        segment("domain", "rl", "b.ipa.test", "c.ipa.test", "right-left"),
      ],
      colors
    );
    const arrows = edges.map((e) => [e.arrowAtSource, e.arrowAtTarget]);
    expect(arrows).toEqual([
      [true, true],
      [false, true],
      [true, false],
    ]);
  });

  it("filters by suffix and reports dangling segments", () => {
    const model = buildTopologyGraph(
      servers,
      [
        segment("domain", "a-to-b", "a.ipa.test", "b.ipa.test"),
        segment("ca", "a-to-b", "a.ipa.test", "b.ipa.test"),
        segment("domain", "a-to-gone", "a.ipa.test", "gone.ipa.test"),
      ],
      colors,
      ["domain"]
    );
    expect(model.edges.map((e) => e.id)).toEqual(["edge-domain-a-to-b"]);
    expect(model.danglingSegments.map((s) => s.cn)).toEqual(["a-to-gone"]);
    expect(model.nodes.map((n) => n.caption)).toEqual(["a", "b", "c"]);
    expect(model.commonDomain).toBe("ipa.test");
  });

  it("colours ca and domain like the legacy UI and others after them", () => {
    expect(suffixColorIndexes(["domain", "ca", "extra"])).toEqual({
      ca: 0,
      domain: 1,
      extra: 2,
    });
  });
});

describe("common domain (legacy _find_common_domain)", () => {
  it("strips the common domain from the captions", () => {
    expect(
      findCommonDomain(["master.ipa.example.com", "replica.ipa.example.com"])
    ).toBe("ipa.example.com");
    expect(
      findCommonDomain([
        "master.net1.example.com",
        "replica.net1.example.com",
        "replica.net2.example.com",
      ])
    ).toBe("example.com");
    expect(nodeCaption("replica.net2.example.com", "example.com")).toBe(
      "replica.net2"
    );
  });

  it("keeps full names for a single server", () => {
    expect(findCommonDomain(["webui1.ipa.test"])).toBe("");
    expect(nodeCaption("webui1.ipa.test", "")).toBe("webui1.ipa.test");
  });
});

describe("API conversion", () => {
  it("converts segments, servers and verify results", () => {
    expect(
      apiToTopologySegment(
        {
          cn: ["a-to-b"],
          iparepltoposegmentleftnode: ["a"],
          iparepltoposegmentrightnode: ["b"],
          iparepltoposegmentdirection: ["both"],
          nsds5replicatimeout: ["120"],
        },
        "domain"
      )
    ).toMatchObject({
      suffix: "domain",
      cn: "a-to-b",
      iparepltoposegmentdirection: "both",
      nsds5replicatimeout: "120",
      nsds5replicastripattrs: "",
    });
    expect(
      apiToTopologyServer({
        cn: ["a"],
        iparepltopomanagedsuffix_topologysuffix: ["domain", "ca"],
      })
    ).toEqual({ cn: "a", suffixes: ["domain", "ca"] });
    expect(
      apiToVerifyResult("domain", {
        in_order: false,
        connect_errors: [["a", ["a"], ["b", "c"]]],
        max_agmts: 4,
        max_agmts_errors: [["d", ["a", "b", "c", "e", "f"]]],
      })
    ).toEqual({
      suffix: "domain",
      inOrder: false,
      connectErrors: [{ server: "a", unreachable: ["b", "c"] }],
      maxAgreements: 4,
      maxAgreementsErrors: [
        { server: "d", replicas: ["a", "b", "c", "e", "f"] },
      ],
    });
  });

  it("reads attribute level rights", () => {
    expect(canWriteAttribute(undefined, "x")).toBe(true);
    expect(canWriteAttribute({ x: "rscwo" }, "x")).toBe(true);
    expect(canWriteAttribute({ x: "rsc" }, "x")).toBe(false);
    expect(canWriteAttribute({ objectclass: "rscwo" }, "y")).toBe(true);
    expect(canWriteAttribute({ objectclass: "rsc" }, "y")).toBe(false);
  });
});

describe("connecting two servers in the graph (legacy add-agreement)", () => {
  const model = buildTopologyGraph(
    servers,
    [segment("domain", "a-to-b", "a.ipa.test", "b.ipa.test")],
    colors
  );
  const [a, b, c] = model.nodes;

  it("asks for the suffix when the servers share several", () => {
    expect(resolveConnect(model, ["ca", "domain"], a, b)).toEqual({
      action: "choose",
      suffixes: ["ca", "domain"],
    });
  });

  it("selects an existing segment instead of adding another one", () => {
    expect(resolveConnect(model, ["ca", "domain"], b, a, "domain")).toEqual({
      action: "select",
      edgeId: "edge-domain-a-to-b",
    });
  });

  it("adds a segment in the only common suffix", () => {
    // c manages only "domain"
    expect(resolveConnect(model, ["ca", "domain"], a, c)).toEqual({
      action: "add",
      left: "a.ipa.test",
      right: "c.ipa.test",
      suffix: "domain",
    });
    expect(resolveConnect(model, ["ca"], a, c)).toEqual({ action: "none" });
  });
});

describe("circle layout", () => {
  it("places the servers on a circle in name order", () => {
    const positions = circleLayout(["c", "a", "b", "d"], 70);
    // first server at the top, then clockwise
    expect(positions.a).toEqual({ x: -35, y: -195 });
    expect(positions.b.x).toBeGreaterThan(positions.a.x);
    expect(positions.c).toEqual({ x: -35, y: 125 });
    const distance = (p: { x: number; y: number }) =>
      Math.round(Math.hypot(p.x + 35, p.y + 35));
    expect(new Set(Object.values(positions).map(distance))).toEqual(
      new Set([160])
    );
  });

  it("centres a single server", () => {
    expect(circleLayout(["only"], 70)).toEqual({ only: { x: -35, y: -35 } });
  });
});
