import React from "react";
// PatternFly
import { Button, Flex, FlexItem, PageSection } from "@patternfly/react-core";
// React Router
import { Link } from "react-router";
// Layouts
import BreadCrumb from "src/components/layouts/BreadCrumb/BreadCrumb";
import TitleLayout from "src/components/layouts/TitleLayout";
import ToolbarLayout from "src/components/layouts/ToolbarLayout";
// Components
import TopologyTable from "src/components/TopologyServers/TopologyTable";
import RoleStatusLabel from "src/components/TopologyServers/RoleStatusLabel";
import {
  LoadError,
  NotFoundState,
} from "src/components/TopologyServers/PageStates";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useServerRoleFindQuery } from "src/services/rpcTopologyServers";
// Utils
import { useSafeParams } from "src/utils/paramsUtils";
import { ServerRoleEntry } from "src/utils/topologyServersUtils";

type RoleParams = { role: string };

/**
 * Servers of one server role (legacy topology.js nested `server_role`
 * facet): servers where the role is not absent, with their status.
 */
const ServerRoleServers = () => {
  const { t } = useTranslation("topology-servers");
  const { role } = useSafeParams<RoleParams>(["role"]);
  useUpdateRoute({ pathname: "server-roles", noBreadcrumb: true });

  const query = useServerRoleFindQuery({ role });
  const entries = query.data ?? [];
  const servers = entries.filter((entry) => entry.status !== "absent");

  // server_role_find returns one entry per server for every known role,
  // so no entry at all means the role does not exist
  if (query.isSuccess && entries.length === 0) {
    return (
      <PageSection hasBodyWrapper={false}>
        <NotFoundState
          title={t("roleServers.notFoundTitle")}
          body={t("roleServers.notFoundBody", { name: role })}
          backTo="/server-roles"
          backLabel={t("roleServers.backToList")}
          dataCy="server-role-not-found"
        />
      </PageSection>
    );
  }

  return (
    <>
      <PageSection hasBodyWrapper={false}>
        <BreadCrumb
          className="pf-v6-u-mb-sm"
          breadcrumbItems={[
            { name: t("roles.title"), url: "/server-roles" },
            {
              name: role,
              url: "/server-roles/" + encodeURIComponent(role),
              isActive: true,
            },
          ]}
        />
        <TitleLayout
          id="server-role-title"
          headingLevel="h1"
          preText={t("roleServers.titlePrefix")}
          text={role}
        />
      </PageSection>
      <PageSection hasBodyWrapper={false}>
        <ToolbarLayout
          className="pf-v6-u-pt-0 pf-v6-u-pl-lg pf-v6-u-pr-md"
          contentClassName="pf-v6-u-p-0"
          toolbarItems={[
            {
              key: 0,
              element: (
                <Button
                  variant="secondary"
                  data-cy="server-role-button-refresh"
                  onClick={() => query.refetch()}
                  isDisabled={query.isFetching}
                >
                  {t("common:actions.refresh")}
                </Button>
              ),
            },
          ]}
        />
        <Flex direction={{ default: "column" }} className="pf-v6-u-px-lg">
          {query.isError && (
            <FlexItem>
              <LoadError
                title={t("roles.loadError")}
                error={query.error}
                onRetry={() => query.refetch()}
                dataCy="server-role-error"
              />
            </FlexItem>
          )}
          <FlexItem>
            <TopologyTable<ServerRoleEntry>
              ariaLabel={t("roleServers.tableLabel", { name: role })}
              dataCy="server-role-servers-table"
              rows={servers}
              rowKey={(entry) => entry.server_server}
              isLoading={query.isFetching}
              emptyText={t("roleServers.empty")}
              columns={[
                {
                  key: "server_server",
                  title: t("roleServers.columns.server"),
                  render: (entry) => (
                    <Link
                      to={"/servers/" + encodeURIComponent(entry.server_server)}
                      data-cy={"server-role-link-" + entry.server_server}
                    >
                      {entry.server_server}
                    </Link>
                  ),
                },
                {
                  key: "status",
                  title: t("roles.columns.status"),
                  render: (entry) => <RoleStatusLabel status={entry.status} />,
                },
              ]}
            />
          </FlexItem>
        </Flex>
      </PageSection>
    </>
  );
};

export default ServerRoleServers;
