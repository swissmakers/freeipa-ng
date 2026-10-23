/**
 * Topology graph (legacy topology_graph.js) on PatternFly react-topology:
 * IPA servers as nodes, topology segments as edges in the colour of their
 * suffix, with arrows for the replication direction. Several segments
 * between the same two servers (domain + ca) are drawn as separate curves.
 *
 * - Click a segment to select it (legacy "link-selected").
 * - Drag from the handle of a server to another server to add a segment
 *   (legacy semicircle "adders"); with several common suffixes a menu asks
 *   for the suffix. If the segment exists already, it is selected instead.
 * - Servers start on a circle (deterministic, no animation); positions the
 *   user dragged are kept in the browser (legacy localStorage `topo_*`),
 *   "Reset layout" puts all servers back on the circle.
 *
 * The page offers the same actions without a pointer (segment table, Add
 * dialog), so the graph itself is an illustration for assistive technology.
 */
import React from "react";
import {
  action,
  ComponentFactory,
  ConnectorArrow,
  ConnectorChoice,
  CREATE_CONNECTOR_DROP_TYPE,
  createTopologyControlButtons,
  defaultControlButtonsOptions,
  DefaultNode,
  DRAG_NODE_END_EVENT,
  DropTargetSpec,
  Edge,
  Graph,
  GraphComponent,
  graphDropTargetSpec,
  GraphElement,
  isEdge,
  isNode,
  Layer,
  Model,
  ModelKind,
  Node,
  nodeDragSourceSpec,
  NodeShape,
  observer,
  Point,
  SELECTION_EVENT,
  TOP_LAYER,
  TopologyControlBar,
  TopologyView,
  useHover,
  Visualization,
  VisualizationProvider,
  VisualizationSurface,
  withCreateConnector,
  WithCreateConnectorProps,
  withDndDrop,
  WithDndDropProps,
  withDragNode,
  WithDragNodeProps,
  withPanZoom,
  withSelection,
  WithSelectionProps,
} from "@patternfly/react-topology";
import { ServerIcon } from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import {
  circleLayout,
  resolveConnect,
  TopologyGraphEdge,
  TopologyGraphModel,
  TopologyGraphNode,
  TopologyNodePosition,
} from "src/utils/topologyUtils";
import "./TopologyVisualization.css";

const GRAPH_ID = "topology-graph";
const NODE_TYPE = "topology-server";
const EDGE_TYPE = "topology-segment";
const NODE_SIZE = 70;
const ICON_SIZE = 25;
// Distance (px) between the control points of parallel segments
const CURVE_SPACING = 60;
const ARROW_SIZE = 10;

/** Node positions kept in the browser (per-viewer convenience). */
const POSITIONS_KEY = "freeipa-ng.topology-graph.positions";
type Positions = Record<string, TopologyNodePosition>;

const loadPositions = (): Positions => {
  try {
    const raw = window.localStorage.getItem(POSITIONS_KEY);
    const parsed = raw ? JSON.parse(raw) : {};
    return parsed && typeof parsed === "object" ? (parsed as Positions) : {};
  } catch {
    return {};
  }
};

const storePositions = (positions: Positions | null) => {
  try {
    if (positions === null) {
      window.localStorage.removeItem(POSITIONS_KEY);
    } else {
      window.localStorage.setItem(POSITIONS_KEY, JSON.stringify(positions));
    }
  } catch {
    // storage unavailable (private window, blocked site data): ignore
  }
};

export interface TopologyVisualizationProps {
  model: TopologyGraphModel;
  /** Suffixes and their colours (legacy suffix hints). */
  legend: { suffix: string; colorIndex: number }[];
  /** Id of the selected edge (TopologyGraphEdge.id). */
  selectedEdgeId?: string;
  onSelectEdge: (edgeId: string | undefined) => void;
  /** Suffixes segments can be created for by dragging (shown suffixes). */
  connectSuffixes: string[];
  /** A segment should be added between two servers (left, right). */
  onConnect?: (left: string, right: string, suffix: string) => void;
  /** Dragged between two servers that do not share a shown suffix. */
  onConnectNotPossible?: (left: string, right: string) => void;
}

// Latest props, read by the component factory (registered once)
type PropsRef = React.MutableRefObject<TopologyVisualizationProps>;

// --- Edge: curved path in the suffix colour, arrows for the direction ---
type SegmentEdgeProps = {
  element: GraphElement;
} & WithSelectionProps;

const SegmentEdge = observer(
  ({ element, selected, onSelect }: SegmentEdgeProps) => {
    const { t } = useTranslation("topology-replication");
    const [hover, hoverRef] = useHover<SVGGElement>();
    if (!isEdge(element)) return null;
    const edge = element as Edge;
    const data = edge.getData() as TopologyGraphEdge;
    const start = edge.getStartPoint();
    const end = edge.getEndPoint();

    // Control point on the perpendicular through the middle of the segment
    const dx = end.x - start.x;
    const dy = end.y - start.y;
    const length = Math.sqrt(dx * dx + dy * dy) || 1;
    const control = new Point(
      (start.x + end.x) / 2 - (dy / length) * data.curve * CURVE_SPACING,
      (start.y + end.y) / 2 + (dx / length) * data.curve * CURVE_SPACING
    );
    const d = `M${start.x} ${start.y} Q${control.x} ${control.y} ${end.x} ${end.y}`;
    const segment = data.segment;
    const className = [
      "pf-topology__edge",
      "ipa-topology-edge",
      `ipa-topology-suffix-${data.colorIndex}`,
      hover ? "pf-m-hover" : "",
      selected ? "pf-m-selected" : "",
    ]
      .filter(Boolean)
      .join(" ");

    return (
      <Layer id={hover ? TOP_LAYER : undefined}>
        <g
          ref={hoverRef}
          className={className}
          onClick={onSelect}
          data-cy={`topology-graph-edge-${segment.suffix}-${segment.cn}`}
          data-selected={selected ? "true" : "false"}
        >
          <title>
            {t("graph.edgeTitle", {
              suffix: segment.suffix,
              name: segment.cn,
              left: segment.iparepltoposegmentleftnode,
              right: segment.iparepltoposegmentrightnode,
            })}
          </title>
          <path className="pf-topology__edge__background" d={d} />
          <path className="pf-topology__edge__link" d={d} />
          {data.arrowAtTarget && (
            <ConnectorArrow
              startPoint={control}
              endPoint={end}
              size={ARROW_SIZE}
            />
          )}
          {data.arrowAtSource && (
            <ConnectorArrow
              startPoint={control}
              endPoint={start}
              size={ARROW_SIZE}
            />
          )}
        </g>
      </Layer>
    );
  }
);

// --- Node: an IPA server ---
type ServerNodeProps = {
  element: GraphElement;
} & WithSelectionProps &
  WithDragNodeProps &
  WithDndDropProps &
  WithCreateConnectorProps;

const ServerNode = observer((props: ServerNodeProps) => {
  const { element, ...rest } = props;
  if (!isNode(element)) return null;
  const data = element.getData() as TopologyGraphNode;
  const offset = (NODE_SIZE - ICON_SIZE) / 2;
  return (
    <g data-cy={`topology-graph-node-${data.server}`}>
      <title>{data.server}</title>
      <DefaultNode
        element={element}
        {...rest}
        className="ipa-topology-node"
        label={data.caption}
        showLabel
      >
        <g transform={`translate(${offset}, ${offset})`}>
          <ServerIcon width={ICON_SIZE} height={ICON_SIZE} />
        </g>
      </DefaultNode>
    </g>
  );
});

// Servers accept a connector from any other server, even if they share a
// segment already (domain and ca segments between the same servers)
const serverDropTargetSpec: DropTargetSpec<
  GraphElement,
  unknown,
  { canDrop?: boolean; dropTarget?: boolean },
  ServerNodeProps
> = {
  accept: [CREATE_CONNECTOR_DROP_TYPE],
  canDrop: (item, _monitor, props) =>
    isNode(props.element) && item !== props.element,
  collect: (monitor) => ({
    canDrop: monitor.isDragging() && monitor.canDrop(),
    dropTarget: monitor.isOver({ shallow: true }),
  }),
};

const createComponentFactory = (propsRef: PropsRef): ComponentFactory => {
  const onCreate = (
    element: Node,
    target: Node | Graph,
    _event: unknown,
    _hints?: string[],
    choice?: ConnectorChoice
  ): ConnectorChoice[] | void => {
    if (!isNode(target) || target === element) return;
    const props = propsRef.current;
    const left = element.getData() as TopologyGraphNode;
    const right = target.getData() as TopologyGraphNode;
    const result = resolveConnect(
      props.model,
      props.connectSuffixes,
      left,
      right,
      choice?.label
    );
    switch (result.action) {
      case "select":
        props.onSelectEdge(result.edgeId);
        return;
      case "add":
        props.onConnect?.(result.left, result.right, result.suffix);
        return;
      case "choose":
        return result.suffixes.map((label) => ({ label }));
      default:
        props.onConnectNotPossible?.(left.server, right.server);
    }
  };

  return (kind: ModelKind, type: string) => {
    if (kind === ModelKind.graph) {
      return withDndDrop(graphDropTargetSpec())(
        withPanZoom()(withSelection()(GraphComponent))
      );
    }
    if (kind === ModelKind.node && type === NODE_TYPE) {
      return withCreateConnector(onCreate)(
        withDndDrop(serverDropTargetSpec)(
          withDragNode(nodeDragSourceSpec("node", true, true))(ServerNode)
        )
      );
    }
    if (kind === ModelKind.edge && type === EDGE_TYPE) {
      return withSelection()(SegmentEdge);
    }
    return undefined;
  };
};

/**
 * Graph model. `positions` are the top-left corners of the servers; servers
 * without one keep their current position (merge) or, when they are new,
 * get their place on the circle.
 */
const toModel = (model: TopologyGraphModel, positions: Positions): Model => ({
  // legacy zoom range (no zoom above 100 %, also not when fitting)
  graph: { id: GRAPH_ID, type: "graph", scaleExtent: [0.2, 1] },
  nodes: model.nodes.map((node) => ({
    id: node.id,
    type: NODE_TYPE,
    label: node.caption,
    width: NODE_SIZE,
    height: NODE_SIZE,
    shape: NodeShape.ellipse,
    data: node,
    ...(positions[node.server] ?? {}),
  })),
  edges: model.edges.map((edge) => ({
    id: edge.id,
    type: EDGE_TYPE,
    source: edge.source,
    target: edge.target,
    data: edge,
  })),
});

const TopologyVisualization = (props: TopologyVisualizationProps) => {
  const { t } = useTranslation("topology-replication");
  const propsRef = React.useRef(props);
  propsRef.current = props;

  // servers placed in the current graph
  const placed = React.useRef<Set<string>>(new Set());
  // data-layout="done" once the graph is placed and fitted (tests)
  const containerRef = React.useRef<HTMLDivElement>(null);
  const setLayoutState = (state: "running" | "done") =>
    containerRef.current?.setAttribute("data-layout", state);

  const controller = React.useMemo(() => {
    const visualization = new Visualization();
    // render all servers, also those panned out of view (small graphs)
    visualization.setRenderConstraint(false);
    visualization.registerComponentFactory(createComponentFactory(propsRef));
    visualization.addEventListener(SELECTION_EVENT, (ids: string[]) => {
      const edgeIds = new Set(propsRef.current.model.edges.map((e) => e.id));
      propsRef.current.onSelectEdge(ids.find((id) => edgeIds.has(id)));
    });
    return visualization;
  }, []);

  // Fit the graph into the view once the surface has a stable size
  const fitWhenReady = React.useCallback(() => {
    let frames = 0;
    let last = "";
    const tryFit = () => {
      const graph = controller.hasGraph() ? controller.getGraph() : undefined;
      const { width, height } = graph?.getDimensions() ?? {
        width: 0,
        height: 0,
      };
      const size = `${width}x${height}`;
      if (graph && width > 0 && height > 0 && size === last) {
        action(() => graph.fit(80))();
        setLayoutState("done");
      } else if (frames++ < 120) {
        last = size;
        window.requestAnimationFrame(tryFit);
      }
    };
    setLayoutState("running");
    window.requestAnimationFrame(tryFit);
  }, [controller]);

  // Until the user pans, zooms or drags, keep the graph fitted when the
  // view changes its size (page layout, window size)
  const userMoved = React.useRef(false);
  React.useEffect(() => {
    const element = containerRef.current;
    if (!element || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      if (!userMoved.current && placed.current.size > 0) fitWhenReady();
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, [fitWhenReady]);

  // Remember the positions of dragged servers
  React.useEffect(() => {
    const save = () => {
      if (!controller.hasGraph()) return;
      const positions = loadPositions();
      controller
        .getGraph()
        .getNodes()
        .forEach((node) => {
          const data = node.getData() as TopologyGraphNode | undefined;
          if (!data) return;
          const p = node.getPosition();
          positions[data.server] = { x: p.x, y: p.y };
        });
      storePositions(positions);
    };
    controller.addEventListener(DRAG_NODE_END_EVENT, save);
    return () => {
      controller.removeEventListener(DRAG_NODE_END_EVENT, save);
    };
  }, [controller]);

  // Load the model: the first time saved positions or the circle, later
  // servers keep their place and only new ones are placed
  React.useEffect(() => {
    const isFirst = placed.current.size === 0;
    const servers = props.model.nodes.map((n) => n.server);
    const circle = circleLayout(servers, NODE_SIZE);
    const saved = loadPositions();
    const positions: Positions = {};
    servers.forEach((server) => {
      if (isFirst || !placed.current.has(server)) {
        positions[server] = saved[server] ?? circle[server];
      }
    });
    controller.fromModel(toModel(props.model, positions), !isFirst);
    placed.current = new Set(servers);
    if (isFirst && servers.length > 0) fitWhenReady();
  }, [controller, props.model, fitWhenReady]);

  const resetLayout = () => {
    storePositions(null);
    userMoved.current = false;
    const circle = circleLayout(
      props.model.nodes.map((n) => n.server),
      NODE_SIZE
    );
    controller.fromModel(toModel(props.model, circle), true);
    fitWhenReady();
  };

  const selectedIds = React.useMemo(
    () => (props.selectedEdgeId ? [props.selectedEdgeId] : []),
    [props.selectedEdgeId]
  );

  const controlButtons = createTopologyControlButtons({
    ...defaultControlButtonsOptions,
    zoomInTip: t("graph.zoomIn"),
    zoomInAriaLabel: t("graph.zoomIn"),
    zoomInCallback: action(() => {
      controller.getGraph().scaleBy(4 / 3);
    }),
    zoomOutTip: t("graph.zoomOut"),
    zoomOutAriaLabel: t("graph.zoomOut"),
    zoomOutCallback: action(() => {
      controller.getGraph().scaleBy(0.75);
    }),
    fitToScreenTip: t("graph.fitToScreen"),
    fitToScreenAriaLabel: t("graph.fitToScreen"),
    fitToScreenCallback: action(() => {
      controller.getGraph().fit(80);
    }),
    resetViewTip: t("graph.resetLayout"),
    resetViewAriaLabel: t("graph.resetLayout"),
    resetViewCallback: resetLayout,
    legend: false,
  });

  return (
    <div
      className="ipa-topology"
      data-cy="topology-graph-visualization"
      ref={containerRef}
      data-layout="running"
      onMouseDown={() => {
        userMoved.current = true;
      }}
      onWheel={() => {
        userMoved.current = true;
      }}
      role="group"
      aria-label={t("graph.ariaLabel", {
        servers: props.model.nodes.length,
        segments: props.model.edges.length,
      })}
    >
      {props.legend.length > 0 && (
        <div className="ipa-topology-legend" data-cy="topology-graph-legend">
          {props.legend.map(({ suffix, colorIndex }) => (
            <div
              key={suffix}
              className={`ipa-topology-legend__item ipa-topology-suffix-${colorIndex}`}
              data-cy={`topology-graph-legend-${suffix}`}
            >
              <span className="ipa-topology-legend__swatch" />
              <span>{suffix}</span>
            </div>
          ))}
        </div>
      )}
      <TopologyView
        controlBar={<TopologyControlBar controlButtons={controlButtons} />}
      >
        <VisualizationProvider controller={controller}>
          <VisualizationSurface state={{ selectedIds }} />
        </VisualizationProvider>
      </TopologyView>
    </div>
  );
};

export default TopologyVisualization;
