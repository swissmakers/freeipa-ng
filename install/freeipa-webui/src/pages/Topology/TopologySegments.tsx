/**
 * Segments of a topology suffix (legacy nested topologysegment search
 * facet): name, left node, right node and connectivity; add, delete,
 * refresh.
 */
import React from "react";
// PatternFly
import {
  Alert,
  Flex,
  FlexItem,
  PageSection,
  ToolbarItemVariant,
} from "@patternfly/react-core";
// Layouts
import ToolbarLayout, {
  ToolbarItem,
} from "src/components/layouts/ToolbarLayout";
import SearchInputLayout from "src/components/layouts/SearchInputLayout";
import SecondaryButton from "src/components/layouts/SecondaryButton";
// Components
import TopologyTable from "src/components/Topology/TopologyTable";
import TopologyPagination, {
  usePageSlice,
} from "src/components/Topology/TopologyPagination";
import AddTopologySegmentModal from "src/components/modals/TopologyModals/AddTopologySegmentModal";
import DeleteTopologySegmentsModal from "src/components/modals/TopologyModals/DeleteTopologySegmentsModal";
// Redux
import { useAppSelector } from "src/store/hooks";
// Hooks
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useTopologySegmentFindQuery } from "src/services/rpcTopology";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  TOPOLOGY_REQUIRED_DOMAIN_LEVEL,
  TopologySegmentData,
} from "src/utils/topologyUtils";
import { useDirectionLabel } from "./topologyLabels";

interface TopologySegmentsProps {
  suffix: string;
}

const TopologySegments = ({ suffix }: TopologySegmentsProps) => {
  const { t } = useTranslation("topology-replication");
  const directionLabel = useDirectionLabel();
  const { searchValue } = useListPageSearchParams();
  const domainLevel = useAppSelector((state) => state.global.domainLevel);
  const isManaged = domainLevel >= TOPOLOGY_REQUIRED_DOMAIN_LEVEL;

  const { data, error, isFetching, refetch } = useTopologySegmentFindQuery({
    suffix,
    searchValue,
  });
  const segments = React.useMemo(() => data ?? [], [data]);
  const shown = usePageSlice(segments);

  const [selected, setSelected] = React.useState<string[]>([]);
  const [isAddOpen, setIsAddOpen] = React.useState(false);
  const [isDeleteOpen, setIsDeleteOpen] = React.useState(false);

  // Keep only selected segments that still exist
  const selectedSegments = segments.filter((s) => selected.includes(s.cn));

  const onSelect = (segment: TopologySegmentData, isSelected: boolean) =>
    setSelected((current) =>
      isSelected
        ? [...current.filter((cn) => cn !== segment.cn), segment.cn]
        : current.filter((cn) => cn !== segment.cn)
    );

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <SearchInputLayout
          dataCy="search"
          name="search"
          ariaLabel={t("segments.searchLabel")}
          placeholder={t("common:actions.search")}
        />
      ),
      toolbarItemVariant: ToolbarItemVariant.label,
      toolbarItemGap: { default: "gapMd" },
    },
    { key: 1, toolbarItemVariant: ToolbarItemVariant.separator },
    {
      key: 2,
      element: (
        <SecondaryButton
          dataCy="topology-segments-button-refresh"
          onClickHandler={() => {
            setSelected([]);
            void refetch();
          }}
          isDisabled={isFetching}
        >
          {t("common:actions.refresh")}
        </SecondaryButton>
      ),
    },
    {
      key: 3,
      element: (
        <SecondaryButton
          dataCy="topology-segments-button-delete"
          onClickHandler={() => setIsDeleteOpen(true)}
          isDisabled={selectedSegments.length === 0 || isFetching || !isManaged}
        >
          {t("common:actions.delete")}
        </SecondaryButton>
      ),
    },
    {
      key: 4,
      element: (
        <SecondaryButton
          dataCy="topology-segments-button-add"
          onClickHandler={() => setIsAddOpen(true)}
          isDisabled={isFetching || !isManaged}
        >
          {t("common:actions.add")}
        </SecondaryButton>
      ),
    },
    {
      key: 5,
      element: (
        <TopologyPagination
          itemCount={segments.length}
          widgetId="pagination-options-menu-top"
          isCompact
        />
      ),
      toolbarItemAlignment: { default: "alignEnd" },
    },
  ];

  return (
    <PageSection hasBodyWrapper={false} data-cy="topology-segments">
      <Flex direction={{ default: "column" }}>
        {!isManaged && (
          <FlexItem>
            <Alert
              variant="info"
              isInline
              title={t("graph.insufficientDomainLevel", {
                level: TOPOLOGY_REQUIRED_DOMAIN_LEVEL,
              })}
              data-cy="topology-segments-domain-level"
            />
          </FlexItem>
        )}
        <FlexItem>
          <ToolbarLayout toolbarItems={toolbarItems} />
        </FlexItem>
        <FlexItem>
          {error ? (
            <Alert
              variant="danger"
              isInline
              title={t("segments.loadFailed")}
              data-cy="topology-segments-error"
            >
              {describeError(error)}
            </Alert>
          ) : (
            <TopologyTable<TopologySegmentData>
              dataCy="topology-segments-table"
              ariaLabel={t("segments.tableLabel", { suffix })}
              columns={[
                { key: "cn", title: t("fields.segmentName") },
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
              rows={shown}
              getRowId={(segment) => segment.cn}
              getRowLink={(segment) =>
                `/topology-suffixes/${encodeURIComponent(
                  suffix
                )}/segments/${encodeURIComponent(segment.cn)}`
              }
              isLoading={isFetching}
              selection={{
                variant: "checkbox",
                isSelected: (segment) => selected.includes(segment.cn),
                onSelect,
                onSelectAll: (isSelected) =>
                  setSelected(isSelected ? shown.map((s) => s.cn) : []),
              }}
              emptyBody={t("segments.empty")}
            />
          )}
        </FlexItem>
        <FlexItem>
          <TopologyPagination
            itemCount={segments.length}
            widgetId="pagination-options-menu-bottom"
            variant="bottom"
          />
        </FlexItem>
      </Flex>
      <AddTopologySegmentModal
        isOpen={isAddOpen}
        onClose={() => setIsAddOpen(false)}
        suffix={suffix}
      />
      <DeleteTopologySegmentsModal
        isOpen={isDeleteOpen}
        onClose={() => setIsDeleteOpen(false)}
        segments={selectedSegments.map((s) => ({ suffix, cn: s.cn }))}
        onDeleted={(deleted) =>
          setSelected((current) =>
            current.filter((cn) => !deleted.some((d) => d.cn === cn))
          )
        }
      />
    </PageSection>
  );
};

export default TopologySegments;
