import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, screen, within, configure } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockIpaServer, MockIpaServer } from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import type { TopologyVisualizationProps } from "src/components/TopologyVisualization/TopologyVisualization";
import TopologyGraph from "src/pages/Topology/TopologyGraph";
import { segmentEntry, topologyHandlers } from "./fixtures";

// the suites run in parallel: allow slow first renders
configure({ asyncUtilTimeout: 15000 });

// The SVG graph (react-topology) is tested in the browser (Cypress); here a
// stand-in records the model and offers the graph's callbacks as buttons.
let graphProps: TopologyVisualizationProps | undefined;
vi.mock("src/components/TopologyVisualization/TopologyVisualization", () => ({
  default: (props: TopologyVisualizationProps) => {
    graphProps = props;
    return (
      <div data-testid="graph">
        {props.model.edges.map((edge) => (
          <button
            type="button"
            key={edge.id}
            onClick={() => props.onSelectEdge(edge.id)}
          >
            {edge.id}
          </button>
        ))}
        <button
          type="button"
          onClick={() =>
            props.onConnect?.("ipa1.ipa.test", "ipa3.ipa.test", "ca")
          }
        >
          connect ipa1 ipa3
        </button>
      </div>
    );
  },
}));

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
  graphProps = undefined;
});

const renderPage = (route = "/topology-graph", metadata = adminMetadata()) =>
  renderWithProviders(<TopologyGraph />, { route, metadata });

const edgeIds = () => graphProps?.model.edges.map((e) => e.id).sort();

describe("Topology graph", { timeout: 30000 }, () => {
  it("loads servers, suffixes and all segments in two batches", async () => {
    server = mockIpaServer({ handlers: topologyHandlers() });
    renderPage();

    await screen.findByTestId("graph");
    expect(
      screen.getByRole("heading", { name: "Topology graph (ipa.test)" })
    ).toBeInTheDocument();
    expect(graphProps?.model.nodes.map((n) => n.caption)).toEqual([
      "ipa1",
      "ipa2",
      "ipa3",
    ]);
    // domain and ca segments between the same servers: distinct edges
    expect(edgeIds()).toEqual([
      "edge-ca-ipa1.ipa.test-to-ipa2.ipa.test",
      "edge-domain-ipa1.ipa.test-to-ipa2.ipa.test",
      "edge-domain-ipa2.ipa.test-to-ipa3.ipa.test",
    ]);

    const serverFind = server.callsOf("server_find")[0];
    expect(serverFind.inBatch).toBe(true);
    expect(serverFind.options).toMatchObject({
      sizelimit: 0,
      no_members: false,
    });
    expect(
      server.callsOf("topologysegment_find").map((c) => c.args[0])
    ).toEqual(["ca", "domain"]);
    expect(server.callsOf("topologysegment_find").every((c) => c.inBatch)).toBe(
      true
    );
  });

  it("filters the segments by suffix", async () => {
    server = mockIpaServer({ handlers: topologyHandlers() });
    renderPage();
    const user = userEvent.setup();
    await screen.findByTestId("graph");

    await user.click(screen.getByRole("button", { name: "ca" }));
    expect(edgeIds()).toEqual(["edge-ca-ipa1.ipa.test-to-ipa2.ipa.test"]);
    expect(graphProps?.connectSuffixes).toEqual(["ca"]);
    const table = screen.getByRole("grid", { name: "Topology segments" });
    expect(within(table).getAllByRole("row")).toHaveLength(2);

    await user.click(screen.getByRole("button", { name: "All suffixes" }));
    expect(edgeIds()).toHaveLength(3);
  });

  it("deletes the segment selected in the graph", async () => {
    server = mockIpaServer({ handlers: topologyHandlers() });
    renderPage();
    const user = userEvent.setup();
    await screen.findByTestId("graph");

    const deleteButton = screen.getByRole("button", { name: "Delete" });
    expect(deleteButton).toBeDisabled();
    await user.click(
      screen.getByRole("button", {
        name: "edge-ca-ipa1.ipa.test-to-ipa2.ipa.test",
      })
    );
    expect(graphProps?.selectedEdgeId).toBe(
      "edge-ca-ipa1.ipa.test-to-ipa2.ipa.test"
    );
    // the table row is selected too
    expect(
      screen.getByLabelText("Select ca: ipa1.ipa.test-to-ipa2.ipa.test")
    ).toBeChecked();

    await user.click(deleteButton);
    const dialog = await screen.findByRole("dialog", {
      name: /Delete topology segments/,
    });
    await user.click(within(dialog).getByRole("button", { name: "Delete" }));

    expect(
      await screen.findByText("Topology segment deleted")
    ).toBeInTheDocument();
    expect(server.callsOf("topologysegment_del")[0].args).toEqual([
      "ca",
      "ipa1.ipa.test-to-ipa2.ipa.test",
    ]);
    // the graph is reloaded without the segment
    await vi.waitFor(() => expect(edgeIds()).toHaveLength(2));
    expect(screen.getByRole("button", { name: "Delete" })).toBeDisabled();
  });

  it("selects a segment from the table (keyboard alternative)", async () => {
    server = mockIpaServer({ handlers: topologyHandlers() });
    renderPage();
    const user = userEvent.setup();
    await screen.findByTestId("graph");

    await user.click(
      screen.getByLabelText("Select domain: ipa2.ipa.test-to-ipa3.ipa.test")
    );
    expect(graphProps?.selectedEdgeId).toBe(
      "edge-domain-ipa2.ipa.test-to-ipa3.ipa.test"
    );
    expect(screen.getByRole("button", { name: "Delete" })).toBeEnabled();
  });

  it("adds a segment between the servers connected in the graph", async () => {
    server = mockIpaServer({ handlers: topologyHandlers() });
    renderPage();
    const user = userEvent.setup();
    await screen.findByTestId("graph");

    await user.click(screen.getByRole("button", { name: "connect ipa1 ipa3" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Add topology segment",
    });
    // prefilled like the legacy dialog (suffix, left and right node)
    expect(within(dialog).getByLabelText(/Topology suffix/)).toHaveTextContent(
      "ca"
    );
    expect(within(dialog).getByLabelText(/Left node/)).toHaveTextContent(
      "ipa1.ipa.test"
    );
    expect(within(dialog).getByLabelText(/Right node/)).toHaveTextContent(
      "ipa3.ipa.test"
    );
    await user.click(within(dialog).getByRole("button", { name: "Add" }));

    expect(
      await screen.findByText('Segment "ipa1.ipa.test-to-ipa3.ipa.test" added')
    ).toBeInTheDocument();
    const call = server.callsOf("topologysegment_add")[0];
    expect(call.args).toEqual(["ca"]);
    expect(call.options).toMatchObject({
      iparepltoposegmentleftnode: "ipa1.ipa.test",
      iparepltoposegmentrightnode: "ipa3.ipa.test",
    });
    // the new segment is shown and selected
    await vi.waitFor(() =>
      expect(graphProps?.selectedEdgeId).toBe(
        "edge-ca-ipa1.ipa.test-to-ipa3.ipa.test"
      )
    );
  });

  it("verifies the topology of the shown suffixes", async () => {
    server = mockIpaServer({ handlers: topologyHandlers() });
    renderPage();
    const user = userEvent.setup();
    await screen.findByTestId("graph");

    await user.click(screen.getByRole("button", { name: "Verify topology" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Verify replication topology",
    });
    expect(
      await within(dialog).findByText(
        'Replication topology of suffix "domain" is in order.'
      )
    ).toBeInTheDocument();
    expect(dialog).toHaveTextContent(
      'Replication topology of suffix "ca" contains errors.'
    );
    expect(server.callsOf("topologysuffix_verify").map((c) => c.args)).toEqual([
      ["ca"],
      ["domain"],
    ]);
  });

  it("lists segments of unknown servers instead of drawing them", async () => {
    server = mockIpaServer({
      handlers: topologyHandlers({
        domain: [segmentEntry("ipa1.ipa.test", "old.ipa.test")],
        ca: [],
      }),
    });
    renderPage();
    await screen.findByTestId("graph");
    expect(
      screen.getByText(
        "1 segment connects servers that do not exist and is not drawn"
      )
    ).toBeInTheDocument();
    expect(edgeIds()).toEqual([]);
    expect(
      screen.getByRole("link", { name: "ipa1.ipa.test-to-old.ipa.test" })
    ).toBeInTheDocument();
  });

  it("shows the legacy message below domain level 1", async () => {
    server = mockIpaServer({ handlers: topologyHandlers() });
    renderPage("/topology-graph", adminMetadata({ domainLevel: 0 }));
    expect(
      await screen.findByText(
        "Managed topology requires minimal domain level 1"
      )
    ).toBeInTheDocument();
    expect(screen.queryByTestId("graph")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add" })).toBeDisabled();
    expect(server.callsOf("topologysegment_find")).toHaveLength(0);
  });
});
