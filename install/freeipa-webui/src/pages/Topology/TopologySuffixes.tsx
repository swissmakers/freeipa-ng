/**
 * Topology suffixes (legacy topologysuffix search facet): suffix name and
 * managed LDAP suffix DN. Suffixes are created by IPA itself, so the page
 * only searches and refreshes (legacy `no_update`).
 */
import React from "react";
// PatternFly
import { Alert, ToolbarItemVariant } from "@patternfly/react-core";
// Layouts
import PageLayout from "src/components/layouts/PageLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
import SearchInputLayout from "src/components/layouts/SearchInputLayout";
import SecondaryButton from "src/components/layouts/SecondaryButton";
// Components
import TopologyTable from "src/components/Topology/TopologyTable";
import TopologyPagination, {
  usePageSlice,
} from "src/components/Topology/TopologyPagination";
// Hooks
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useTopologySuffixFindQuery } from "src/services/rpcTopology";
import { describeError } from "src/services/rpcErrors";
// Data types
import { TopologySuffix } from "src/utils/datatypes/globalDataTypes";

const PATHNAME = "topology-suffixes";

const TopologySuffixes = () => {
  const { t } = useTranslation("topology-replication");
  const { searchValue } = useListPageSearchParams();

  const { data, error, isFetching, refetch } =
    useTopologySuffixFindQuery(searchValue);
  const suffixes = React.useMemo(() => data ?? [], [data]);
  const shown = usePageSlice(suffixes);

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <SearchInputLayout
          dataCy="search"
          name="search"
          ariaLabel={t("suffixes.searchLabel")}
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
          dataCy="topology-suffixes-button-refresh"
          onClickHandler={() => void refetch()}
          isDisabled={isFetching}
        >
          {t("common:actions.refresh")}
        </SecondaryButton>
      ),
    },
    {
      key: 3,
      element: (
        <TopologyPagination
          itemCount={suffixes.length}
          widgetId="pagination-options-menu-top"
          isCompact
        />
      ),
      toolbarItemAlignment: { default: "alignEnd" },
    },
  ];

  return (
    <PageLayout
      title={t("suffixes.title")}
      pathname={PATHNAME}
      hasAlerts
      toolbarItems={toolbarItems}
      pagination={
        <TopologyPagination
          itemCount={suffixes.length}
          widgetId="pagination-options-menu-bottom"
          variant="bottom"
        />
      }
    >
      {error ? (
        <Alert
          variant="danger"
          isInline
          title={t("suffixes.loadFailed")}
          data-cy="topology-suffixes-error"
        >
          {describeError(error)}
        </Alert>
      ) : (
        <TopologyTable<TopologySuffix>
          dataCy="topology-suffixes-table"
          ariaLabel={t("suffixes.tableLabel")}
          columns={[
            { key: "cn", title: t("fields.suffixName") },
            {
              key: "iparepltopoconfroot",
              title: t("fields.iparepltopoconfroot"),
            },
          ]}
          rows={shown}
          getRowId={(suffix) => suffix.cn}
          getRowLink={(suffix) =>
            `/${PATHNAME}/${encodeURIComponent(suffix.cn)}`
          }
          isLoading={isFetching}
        />
      )}
    </PageLayout>
  );
};

export default TopologySuffixes;
