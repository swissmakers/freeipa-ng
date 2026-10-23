import React from "react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  render,
  screen,
  waitFor,
  configure,
} from "@testing-library/react";
import TopologyVisualization from "src/components/TopologyVisualization/TopologyVisualization";
import {
  buildTopologyGraph,
  suffixColorIndexes,
  TopologySegmentData,
} from "src/utils/topologyUtils";

// the suites run in parallel: allow slow first renders
configure({ asyncUtilTimeout: 15000 });

// jsdom has no layout: give the surface a size and SVG text a box
beforeAll(() => {
  if (!("ResizeObserver" in window)) {
    (window as unknown as { ResizeObserver: unknown }).ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
  }
  const proto = window.SVGElement.prototype as unknown as {
    getBBox?: () => DOMRect;
    getComputedTextLength?: () => number;
  };
  proto.getBBox ??= () => ({ x: 0, y: 0, width: 40, height: 12 }) as DOMRect;
  proto.getComputedTextLength ??= () => 40;
});

afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

const segment = (
  suffix: string,
  left: string,
  right: string
): TopologySegmentData => ({
  suffix,
  cn: `${left}-to-${right}`,
  iparepltoposegmentleftnode: left,
  iparepltoposegmentrightnode: right,
  iparepltoposegmentdirection: "both",
  nsds5replicaenabled: "",
  nsds5replicatimeout: "",
  nsds5replicastripattrs: "",
  nsds5replicatedattributelist: "",
  nsds5replicatedattributelisttotal: "",
});

const model = buildTopologyGraph(
  [
    { cn: "a.ipa.test", suffixes: ["domain", "ca"] },
    { cn: "b.ipa.test", suffixes: ["domain", "ca"] },
  ],
  [
    segment("domain", "a.ipa.test", "b.ipa.test"),
    segment("ca", "a.ipa.test", "b.ipa.test"),
  ],
  suffixColorIndexes(["ca", "domain"])
);

describe("TopologyVisualization", () => {
  it(
    "draws servers, one edge per segment and the suffix legend",
    {
      timeout: 30000,
    },
    async () => {
      render(
        <TopologyVisualization
          model={model}
          legend={[
            { suffix: "ca", colorIndex: 0 },
            { suffix: "domain", colorIndex: 1 },
          ]}
          onSelectEdge={vi.fn()}
          connectSuffixes={["ca", "domain"]}
        />
      );

      expect(
        screen.getByRole("group", {
          name: "Topology graph with 2 servers and 2 segments",
        })
      ).toBeInTheDocument();
      expect(screen.getByText("domain")).toBeInTheDocument();
      expect(
        screen.getByRole("button", { name: "Zoom in" })
      ).toBeInTheDocument();
      expect(
        screen.getByRole("button", { name: "Reset layout" })
      ).toBeInTheDocument();

      await waitFor(
        () =>
          expect(
            document.querySelector("[data-cy='topology-graph-node-a.ipa.test']")
          ).not.toBeNull(),
        { timeout: 10000 }
      );
      expect(
        document.querySelector(
          "[data-cy='topology-graph-edge-domain-a.ipa.test-to-b.ipa.test']"
        )
      ).not.toBeNull();
      expect(
        document.querySelector(
          "[data-cy='topology-graph-edge-ca-a.ipa.test-to-b.ipa.test']"
        )
      ).not.toBeNull();
    }
  );

  it("reports the clicked segment", { timeout: 30000 }, async () => {
    const onSelectEdge = vi.fn();
    render(
      <TopologyVisualization
        model={model}
        legend={[]}
        onSelectEdge={onSelectEdge}
        connectSuffixes={["ca", "domain"]}
      />
    );
    let edge: Element | null = null;
    await waitFor(
      () => {
        edge = document.querySelector(
          "[data-cy='topology-graph-edge-ca-a.ipa.test-to-b.ipa.test']"
        );
        expect(edge).not.toBeNull();
      },
      { timeout: 10000 }
    );
    (edge as unknown as SVGGElement).dispatchEvent(
      new MouseEvent("click", { bubbles: true })
    );
    expect(onSelectEdge).toHaveBeenCalledWith(
      "edge-ca-a.ipa.test-to-b.ipa.test"
    );
  });
});
