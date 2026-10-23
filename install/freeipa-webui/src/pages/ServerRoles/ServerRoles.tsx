import React from "react";
// PatternFly
import {
  Button,
  Card,
  CardBody,
  CardTitle,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Flex,
  FlexItem,
  Title,
} from "@patternfly/react-core";
// React Router
import { Link } from "react-router";
// Layouts
import PageLayout from "src/components/layouts/PageLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
// Components
import TopologyTable from "src/components/TopologyServers/TopologyTable";
import RoleStatusLabel from "src/components/TopologyServers/RoleStatusLabel";
import { LoadError } from "src/components/TopologyServers/PageStates";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import {
  useServerRoleListQuery,
  useTopologyServerAttributesQuery,
} from "src/services/rpcTopologyServers";
// Utils
import { AggregatedRole } from "src/utils/topologyServersUtils";

const ServerLinks = (props: { servers: string[]; dataCy: string }) => {
  const { t } = useTranslation("topology-servers");
  if (props.servers.length === 0) {
    return <span data-cy={props.dataCy}>{t("roles.none")}</span>;
  }
  return (
    <span data-cy={props.dataCy}>
      {props.servers.map((server, idx) => (
        <React.Fragment key={server}>
          {idx > 0 && ", "}
          <Link to={"/servers/" + encodeURIComponent(server)}>{server}</Link>
        </React.Fragment>
      ))}
    </span>
  );
};

/**
 * Server roles (legacy topology.js `server_role` search facet): every role
 * with its best status over all servers and the servers that have it, plus
 * the role attributes of the configuration (CA renewal master, DNSSec key
 * master, PKINIT servers, hidden servers).
 */
const ServerRoles = () => {
  const { t } = useTranslation("topology-servers");
  const rolesQuery = useServerRoleListQuery();
  const attributesQuery = useTopologyServerAttributesQuery();
  const attributes = attributesQuery.data;

  const refresh = () => {
    rolesQuery.refetch();
    attributesQuery.refetch();
  };

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy="server-roles-button-refresh"
          onClick={refresh}
          isDisabled={rolesQuery.isFetching}
        >
          {t("common:actions.refresh")}
        </Button>
      ),
    },
  ];

  return (
    <PageLayout
      title={t("roles.title")}
      pathname="server-roles"
      hasAlerts
      toolbarItems={toolbarItems}
    >
      <Flex direction={{ default: "column" }} className="pf-v6-u-px-lg">
        {rolesQuery.isError && (
          <FlexItem>
            <LoadError
              title={t("roles.loadError")}
              error={rolesQuery.error}
              onRetry={() => rolesQuery.refetch()}
              dataCy="server-roles-error"
            />
          </FlexItem>
        )}
        <FlexItem>
          <TopologyTable<AggregatedRole>
            ariaLabel={t("roles.title")}
            dataCy="server-roles-table"
            rows={rolesQuery.data ?? []}
            rowKey={(role) => role.role_servrole}
            isLoading={rolesQuery.isFetching}
            emptyText={t("roles.empty")}
            columns={[
              {
                key: "role_servrole",
                title: t("roles.columns.role"),
                render: (role) => (
                  <Link
                    to={
                      "/server-roles/" + encodeURIComponent(role.role_servrole)
                    }
                    data-cy={"server-roles-link-" + role.role_servrole}
                  >
                    {role.role_servrole}
                  </Link>
                ),
              },
              {
                key: "status",
                title: t("roles.columns.status"),
                render: (role) => <RoleStatusLabel status={role.status} />,
              },
              {
                key: "servers",
                title: t("roles.columns.servers"),
                render: (role) => (
                  <ServerLinks
                    servers={role.servers}
                    dataCy={"server-roles-servers-" + role.role_servrole}
                  />
                ),
              },
            ]}
          />
        </FlexItem>
        <FlexItem>
          <Card isCompact data-cy="server-roles-attributes">
            <CardTitle>
              <Title headingLevel="h2" size="lg">
                {t("roles.attributes.title")}
              </Title>
            </CardTitle>
            <CardBody>
              {attributesQuery.isError ? (
                <LoadError
                  title={t("roles.attributes.loadError")}
                  error={attributesQuery.error}
                  onRetry={() => attributesQuery.refetch()}
                  dataCy="server-roles-attributes-error"
                />
              ) : (
                <DescriptionList
                  isHorizontal
                  isCompact
                  horizontalTermWidthModifier={{ default: "24ch" }}
                >
                  <DescriptionListGroup>
                    <DescriptionListTerm>
                      {t("roles.attributes.caRenewalMaster")}
                    </DescriptionListTerm>
                    <DescriptionListDescription>
                      {attributes && (
                        <ServerLinks
                          servers={
                            attributes.caRenewalMaster
                              ? [attributes.caRenewalMaster]
                              : []
                          }
                          dataCy="server-roles-ca-renewal-master"
                        />
                      )}
                    </DescriptionListDescription>
                  </DescriptionListGroup>
                  <DescriptionListGroup>
                    <DescriptionListTerm>
                      {t("roles.attributes.dnssecKeyMaster")}
                    </DescriptionListTerm>
                    <DescriptionListDescription>
                      {attributes && (
                        <ServerLinks
                          servers={
                            attributes.dnssecKeyMaster
                              ? [attributes.dnssecKeyMaster]
                              : []
                          }
                          dataCy="server-roles-dnssec-key-master"
                        />
                      )}
                    </DescriptionListDescription>
                  </DescriptionListGroup>
                  <DescriptionListGroup>
                    <DescriptionListTerm>
                      {t("roles.attributes.pkinitServers")}
                    </DescriptionListTerm>
                    <DescriptionListDescription>
                      {attributes && (
                        <ServerLinks
                          servers={attributes.pkinitServers}
                          dataCy="server-roles-pkinit-servers"
                        />
                      )}
                    </DescriptionListDescription>
                  </DescriptionListGroup>
                  <DescriptionListGroup>
                    <DescriptionListTerm>
                      {t("roles.attributes.hiddenServers")}
                    </DescriptionListTerm>
                    <DescriptionListDescription>
                      {attributes && (
                        <ServerLinks
                          servers={attributes.hiddenServers}
                          dataCy="server-roles-hidden-servers"
                        />
                      )}
                    </DescriptionListDescription>
                  </DescriptionListGroup>
                </DescriptionList>
              )}
            </CardBody>
          </Card>
        </FlexItem>
      </Flex>
    </PageLayout>
  );
};

export default ServerRoles;
