/**
 * Topology graph (legacy topology-graph facet, topology.js:897-1190 and
 * topology_graph.js): IPA servers and the replication segments of all
 * suffixes. Actions: refresh, add segment (dialog or by dragging from one
 * server to another), delete the selected segment, verify the topology.
 * New: suffix filter, segment table (keyboard access to all segments,
 * including dangling ones), node positions kept in the browser.
 */
import React from "react";
// PatternFly
import {
  Alert,
  Flex,
  FlexItem,
  PageSection,
  ToggleGroup,
  ToggleGroupItem,
  ToolbarItemVariant,
} from "@patternfly/react-core";
// Router
import { useSearchParams } from "react-router";
// Layouts
import TitleLayout from "src/components/layouts/TitleLayout";
import ToolbarLayout, {
  ToolbarItem,
} from "src/components/layouts/ToolbarLayout";
import SecondaryButton from "src/components/layouts/SecondaryButton";
// Components
import TopologyVisualization from "src/components/TopologyVisualization/TopologyVisualization";
import TopologyTable from "src/components/Topology/TopologyTable";
import AddTopologySegmentModal, {
  AddTopologySegmentDefaults,
} from "src/components/modals/TopologyModals/AddTopologySegmentModal";
import DeleteTopologySegmentsModal from "src/components/modals/TopologyModals/DeleteTopologySegmentsModal";
import VerifyTopologyModal from "src/components/modals/TopologyModals/VerifyTopologyModal";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useTopologyGraphDataQuery } from "src/services/rpcTopology";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  buildTopologyGraph,
  edgeId,
  segmentKey,
  suffixColorIndexes,
  TOPOLOGY_REQUIRED_DOMAIN_LEVEL,
  TopologySegmentData,
} from "src/utils/topologyUtils";
import { useDirectionLabel } from "./topologyLabels";
import { TopologyPageSpinner } from "./TopologyPageStates";

const PATHNAME = "topology-graph";
const ALL_SUFFIXES = "";

const TopologyGraph = () => {
  const { t } = useTranslation("topology-replication");
  const dispatch = useAppDispatch();
  const directionLabel = useDirectionLabel();
  useUpdateRoute({ pathname: PATHNAME });

  const domainLevel = useAppSelector((state) => state.global.domainLevel);
  const isManaged = domainLevel >= TOPOLOGY_REQUIRED_DOMAIN_LEVEL;

  // Suffix filter in the URL (?suffix=domain), all suffixes by default
  const [params, setParams] = useSearchParams();
  const suffixParam = params.get("suffix") ?? ALL_SUFFIXES;
  const setSuffixFilter = (suffix: string) =>
    setParams(
      (current) => {
        if (suffix === ALL_SUFFIXES) {
          current.delete("suffix");
        } else {
          current.set("suffix", suffix);
        }
        return current;
      },
      { replace: true }
    );

  const query = useTopologyGraphDataQuery(undefined, { skip: !isManaged });
  const { data, error, isLoading, isFetching, refetch } = query;

  const allSuffixes = React.useMemo(
    () => (data?.suffixes ?? []).map((s) => s.cn).sort(),
    [data]
  );
  const suffixFilter = allSuffixes.includes(suffixParam)
    ? suffixParam
    : ALL_SUFFIXES;
  const shownSuffixes = React.useMemo(
    () => (suffixFilter === ALL_SUFFIXES ? allSuffixes : [suffixFilter]),
    [allSuffixes, suffixFilter]
  );

  const colorIndexes = React.useMemo(
    () => suffixColorIndexes(allSuffixes),
    [allSuffixes]
  );
  const model = React.useMemo(
    () =>
      buildTopologyGraph(
        data?.servers ?? [],
        data?.segments ?? [],
        colorIndexes,
        shownSuffixes
      ),
    [data, colorIndexes, shownSuffixes]
  );
  const legend = React.useMemo(
    () =>
      shownSuffixes.map((suffix) => ({
        suffix,
        colorIndex: colorIndexes[suffix] ?? 0,
      })),
    [shownSuffixes, colorIndexes]
  );

  const shownSegments = React.useMemo(
    () =>
      (data?.segments ?? [])
        .filter((s) => shownSuffixes.includes(s.suffix))
        .sort(
          (a, b) => a.suffix.localeCompare(b.suffix) || a.cn.localeCompare(b.cn)
        ),
    [data, shownSuffixes]
  );

  // Selected segment (graph edge or table row)
  const [selectedKey, setSelectedKey] = React.useState<string | undefined>();
  const selectedSegment = shownSegments.find(
    (s) => segmentKey(s) === selectedKey
  );
  const selectedEdgeId =
    selectedSegment && model.edges.some((e) => e.segment === selectedSegment)
      ? edgeId(selectedSegment)
      : undefined;

  const onSelectEdge = (id: string | undefined) => {
    const edge = model.edges.find((e) => e.id === id);
    setSelectedKey(edge ? segmentKey(edge.segment) : undefined);
  };

  const [addDefaults, setAddDefaults] = React.useState<
    AddTopologySegmentDefaults | undefined
  >();
  const [isDeleteOpen, setIsDeleteOpen] = React.useState(false);
  const [isVerifyOpen, setIsVerifyOpen] = React.useState(false);

  const title = model.commonDomain
    ? t("graph.titleWithDomain", { domain: model.commonDomain })
    : t("graph.title");

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <ToggleGroup
          aria-label={t("graph.suffixFilter")}
          data-cy="topology-graph-suffix-filter"
        >
          <ToggleGroupItem
            text={t("graph.allSuffixes")}
            buttonId="topology-graph-filter-all"
            data-cy="topology-graph-filter-all"
            isSelected={suffixFilter === ALL_SUFFIXES}
            onChange={() => setSuffixFilter(ALL_SUFFIXES)}
          />
          {allSuffixes.map((suffix) => (
            <ToggleGroupItem
              key={suffix}
              text={suffix}
              buttonId={`topology-graph-filter-${suffix}`}
              data-cy={`topology-graph-filter-${suffix}`}
              isSelected={suffixFilter === suffix}
              onChange={() => setSuffixFilter(suffix)}
            />
          ))}
        </ToggleGroup>
      ),
    },
    { key: 1, toolbarItemVariant: ToolbarItemVariant.separator },
    {
      key: 2,
      element: (
        <SecondaryButton
          dataCy="topology-graph-button-refresh"
          onClickHandler={() => void refetch()}
          isDisabled={isFetching || !isManaged}
        >
          {t("common:actions.refresh")}
        </SecondaryButton>
      ),
    },
    {
      key: 3,
      element: (
        <SecondaryButton
          dataCy="topology-graph-button-add"
          onClickHandler={() =>
            setAddDefaults({
              suffix: suffixFilter === ALL_SUFFIXES ? undefined : suffixFilter,
            })
          }
          isDisabled={!isManaged || !data}
        >
          {t("common:actions.add")}
        </SecondaryButton>
      ),
    },
    {
      key: 4,
      element: (
        <SecondaryButton
          dataCy="topology-graph-button-delete"
          onClickHandler={() => setIsDeleteOpen(true)}
          isDisabled={!selectedSegment || !isManaged}
        >
          {t("common:actions.delete")}
        </SecondaryButton>
      ),
    },
    {
      key: 5,
      element: (
        <SecondaryButton
          dataCy="topology-graph-button-verify"
          onClickHandler={() => setIsVerifyOpen(true)}
          isDisabled={!isManaged || shownSuffixes.length === 0}
        >
          {t("verify.action")}
        </SecondaryButton>
      ),
    },
  ];

  let content: React.ReactNode;
  if (!isManaged) {
    // legacy "disabled view"
    content = (
      <Alert
        variant="info"
        isInline
        title={t("graph.insufficientDomainLevel", {
          level: TOPOLOGY_REQUIRED_DOMAIN_LEVEL,
        })}
        data-cy="topology-graph-domain-level"
      />
    );
  } else if (isLoading) {
    content = <TopologyPageSpinner />;
  } else if (error && !data) {
    content = (
      <Alert
        variant="danger"
        isInline
        title={t("graph.loadFailed")}
        data-cy="topology-graph-error"
      >
        {describeError(error)}
      </Alert>
    );
  } else {
    content = (
      <Flex direction={{ default: "column" }}>
        {model.danglingSegments.length > 0 && (
          <FlexItem>
            <Alert
              variant="warning"
              isInline
              title={t("graph.dangling", {
                count: model.danglingSegments.length,
              })}
              data-cy="topology-graph-dangling"
            >
              {model.danglingSegments
                .map((s) =>
                  t("deleteSegments.item", { suffix: s.suffix, name: s.cn })
                )
                .join(", ")}
            </Alert>
          </FlexItem>
        )}
        <FlexItem>
          <TopologyVisualization
            model={model}
            legend={legend}
            selectedEdgeId={selectedEdgeId}
            onSelectEdge={onSelectEdge}
            connectSuffixes={shownSuffixes}
            onConnect={(left, right, suffix) =>
              setAddDefaults({ suffix, left, right })
            }
            onConnectNotPossible={(left, right) =>
              dispatch(
                addAlert({
                  name: "topology-graph-no-common-suffix",
                  title: t("graph.noCommonSuffix", { left, right }),
                  variant: "warning",
                })
              )
            }
          />
        </FlexItem>
        <FlexItem>
          <TitleLayout
            id="topology-graph-segments-title"
            headingLevel="h2"
            text={t("graph.segmentsTitle")}
            className="pf-v6-u-mt-md"
          />
          <TopologyTable<TopologySegmentData>
            dataCy="topology-graph-segments-table"
            ariaLabel={t("graph.segmentsTitle")}
            columns={[
              { key: "cn", title: t("fields.segmentName") },
              { key: "suffix", title: t("fields.suffix") },
              {
                key: "iparepltoposegmentleftnode",
                title: t("fields.leftNode"),
              },
              {
                key: "iparepltoposegmentrightnode",
                title: t("fields.rightNode"),
              },
              {
                key: "iparepltoposegmentdirection",
                title: t("fields.direction"),
                render: (s) => directionLabel(s.iparepltoposegmentdirection),
              },
            ]}
            rows={shownSegments}
            getRowId={segmentKey}
            getRowLabel={(s) =>
              t("deleteSegments.item", { suffix: s.suffix, name: s.cn })
            }
            getRowLink={(s) =>
              `/topology-suffixes/${encodeURIComponent(
                s.suffix
              )}/segments/${encodeURIComponent(s.cn)}`
            }
            isLoading={isFetching && !data}
            selection={{
              variant: "radio",
              isSelected: (s) => segmentKey(s) === selectedKey,
              onSelect: (s, isSelected) =>
                setSelectedKey(isSelected ? segmentKey(s) : undefined),
            }}
            isRowHighlighted={(s) => segmentKey(s) === selectedKey}
            emptyBody={t("graph.noSegments")}
          />
        </FlexItem>
      </Flex>
    );
  }

  return (
    <>
      <PageSection hasBodyWrapper={false}>
        <TitleLayout id="topology-graph-page" headingLevel="h1" text={title} />
      </PageSection>
      <PageSection hasBodyWrapper={false} isFilled>
        <ToolbarLayout toolbarItems={toolbarItems} />
        {content}
      </PageSection>
      <AddTopologySegmentModal
        isOpen={addDefaults !== undefined}
        onClose={() => setAddDefaults(undefined)}
        defaults={addDefaults}
        onAdded={(segment) => setSelectedKey(segmentKey(segment))}
      />
      <DeleteTopologySegmentsModal
        isOpen={isDeleteOpen && !!selectedSegment}
        onClose={() => setIsDeleteOpen(false)}
        segments={
          selectedSegment
            ? [{ suffix: selectedSegment.suffix, cn: selectedSegment.cn }]
            : []
        }
        onDeleted={() => setSelectedKey(undefined)}
      />
      <VerifyTopologyModal
        isOpen={isVerifyOpen}
        onClose={() => setIsVerifyOpen(false)}
        suffixes={shownSuffixes}
      />
    </>
  );
};

export default TopologyGraph;
