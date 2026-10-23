import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Flex,
  FlexItem,
  List,
  ListItem,
  ToolbarItemVariant,
} from "@patternfly/react-core";
// React Router
import { Link } from "react-router";
// Layouts
import PageLayout from "src/components/layouts/PageLayout";
import SearchInputLayout from "src/components/layouts/SearchInputLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
// Components
import TopologyTable, {
  TopologyTableColumn,
} from "src/components/TopologyServers/TopologyTable";
import ListPagination from "src/components/TopologyServers/ListPagination";
import { LoadError } from "src/components/TopologyServers/PageStates";
// Hooks
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useTopologyServerFindQuery } from "src/services/rpcTopologyServers";
// Utils
import {
  singleInstanceServices,
  TopologyServer,
} from "src/utils/topologyServersUtils";

/**
 * IPA servers (legacy topology.js `server` search facet): server name,
 * domain levels, managed suffixes, plus location and enabled roles. Warns
 * when a CA or KRA is installed on one server only.
 */
const Servers = () => {
  const { t } = useTranslation("topology-servers");
  const { page, perPage, searchValue } = useListPageSearchParams();

  const query = useTopologyServerFindQuery({
    criteria: searchValue,
    sizeLimit: 0,
    withRoles: true,
  });
  const servers = query.data?.servers ?? [];
  const shown = servers.slice((page - 1) * perPage, page * perPage);
  const singleServices = singleInstanceServices(servers);

  const columns: TopologyTableColumn<TopologyServer>[] = [
    {
      key: "cn",
      title: t("servers.columns.cn"),
      render: (server) => (
        <Link
          to={"/servers/" + encodeURIComponent(server.cn)}
          data-cy={"servers-link-" + server.cn}
        >
          {server.cn}
        </Link>
      ),
    },
    { key: "ipamindomainlevel", title: t("servers.columns.minLevel") },
    { key: "ipamaxdomainlevel", title: t("servers.columns.maxLevel") },
    {
      key: "iparepltopomanagedsuffix_topologysuffix",
      title: t("servers.columns.suffixes"),
    },
    {
      key: "ipalocation_location",
      title: t("servers.columns.location"),
      render: (server) =>
        server.ipalocation_location ? (
          <Link
            to={"/locations/" + encodeURIComponent(server.ipalocation_location)}
          >
            {server.ipalocation_location}
          </Link>
        ) : (
          ""
        ),
    },
    { key: "enabled_role_servrole", title: t("servers.columns.roles") },
  ];

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <SearchInputLayout
          dataCy="search"
          name="search"
          ariaLabel={t("servers.searchLabel")}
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
        <Button
          variant="secondary"
          data-cy="servers-button-refresh"
          onClick={() => query.refetch()}
          isDisabled={query.isFetching}
        >
          {t("common:actions.refresh")}
        </Button>
      ),
    },
    {
      key: 3,
      element: (
        <ListPagination
          itemCount={servers.length}
          widgetId="servers-pagination-top"
        />
      ),
      toolbarItemAlignment: { default: "alignEnd" },
    },
  ];

  return (
    <PageLayout
      title={t("servers.title")}
      pathname="servers"
      hasAlerts
      toolbarItems={toolbarItems}
      pagination={
        <ListPagination
          itemCount={servers.length}
          variant="bottom"
          widgetId="servers-pagination-bottom"
        />
      }
    >
      <Flex direction={{ default: "column" }} className="pf-v6-u-px-lg">
        {singleServices.length > 0 && (
          <FlexItem>
            <Alert
              variant="warning"
              isInline
              title={t("servers.svcWarningTitle")}
              data-cy="servers-alert-service-replication"
            >
              <p>{t("servers.svcWarningBody")}</p>
              <List>
                {singleServices.map((service) => (
                  <ListItem key={service}>{service}</ListItem>
                ))}
              </List>
            </Alert>
          </FlexItem>
        )}
        {query.isError && (
          <FlexItem>
            <LoadError
              title={t("servers.loadError")}
              error={query.error}
              onRetry={() => query.refetch()}
              dataCy="servers-error"
            />
          </FlexItem>
        )}
        <FlexItem>
          <TopologyTable
            ariaLabel={t("servers.title")}
            dataCy="servers-table"
            rows={shown}
            rowKey={(server) => server.cn}
            columns={columns}
            isLoading={query.isFetching}
            emptyText={t("servers.empty")}
          />
        </FlexItem>
      </Flex>
    </PageLayout>
  );
};

export default Servers;
