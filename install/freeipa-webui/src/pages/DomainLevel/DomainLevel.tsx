import React from "react";
// PatternFly
import {
  Button,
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
import { LoadError } from "src/components/TopologyServers/PageStates";
import SetDomainLevelModal from "src/components/TopologyServers/SetDomainLevelModal";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import {
  useDomainLevelGetQuery,
  useTopologyServerFindQuery,
} from "src/services/rpcTopologyServers";
// Utils
import { TopologyServer } from "src/utils/topologyServersUtils";

/** Levels every server supports: [max of the minimums, min of the maximums]. */
const supportedRange = (servers: TopologyServer[]) => {
  const mins = servers
    .map((s) => Number(s.ipamindomainlevel))
    .filter((n) => !Number.isNaN(n));
  const maxs = servers
    .map((s) => Number(s.ipamaxdomainlevel))
    .filter((n) => !Number.isNaN(n));
  if (mins.length === 0 || maxs.length === 0) return undefined;
  return { min: Math.max(...mins), max: Math.min(...maxs) };
};

/**
 * Domain level (legacy topology.js `domainlevel` details facet): the
 * current level, the levels the servers support, and the action
 * "Set domain level" (`domainlevel_set`).
 */
const DomainLevel = () => {
  const { t } = useTranslation("topology-servers");
  const levelQuery = useDomainLevelGetQuery();
  const serversQuery = useTopologyServerFindQuery({ sizeLimit: 0 });
  const [isModalOpen, setIsModalOpen] = React.useState(false);

  const servers = serversQuery.data?.servers ?? [];
  const range = supportedRange(servers);
  const level = levelQuery.data;

  const refresh = () => {
    levelQuery.refetch();
    serversQuery.refetch();
  };

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy="domain-level-button-refresh"
          onClick={refresh}
          isDisabled={levelQuery.isFetching}
        >
          {t("common:actions.refresh")}
        </Button>
      ),
    },
    {
      key: 1,
      element: (
        <Button
          variant="primary"
          data-cy="domain-level-button-set"
          onClick={() => setIsModalOpen(true)}
          isDisabled={level === undefined}
        >
          {t("domainLevel.set")}
        </Button>
      ),
    },
  ];

  return (
    <PageLayout
      title={t("domainLevel.title")}
      pathname="domain-level"
      hasAlerts
      toolbarItems={toolbarItems}
      modals={
        isModalOpen &&
        level !== undefined && (
          <SetDomainLevelModal
            currentLevel={level}
            maxSupported={range?.max}
            onClose={() => setIsModalOpen(false)}
          />
        )
      }
    >
      <Flex direction={{ default: "column" }} className="pf-v6-u-px-lg">
        {levelQuery.isError && (
          <FlexItem>
            <LoadError
              title={t("domainLevel.loadError")}
              error={levelQuery.error}
              onRetry={() => levelQuery.refetch()}
              dataCy="domain-level-error"
            />
          </FlexItem>
        )}
        <FlexItem>
          <DescriptionList
            isHorizontal
            horizontalTermWidthModifier={{ default: "24ch" }}
            data-cy="domain-level-details"
          >
            <DescriptionListGroup>
              <DescriptionListTerm>
                {t("domainLevel.current")}
              </DescriptionListTerm>
              <DescriptionListDescription data-cy="domain-level-current">
                {level ?? ""}
              </DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>
                {t("domainLevel.supported")}
              </DescriptionListTerm>
              <DescriptionListDescription data-cy="domain-level-supported">
                {range
                  ? t("domainLevel.range", { min: range.min, max: range.max })
                  : ""}
              </DescriptionListDescription>
            </DescriptionListGroup>
          </DescriptionList>
        </FlexItem>
        <FlexItem>
          <Title headingLevel="h2" className="pf-v6-u-mt-md pf-v6-u-mb-sm">
            {t("domainLevel.serversTitle")}
          </Title>
          {serversQuery.isError && (
            <LoadError
              title={t("servers.loadError")}
              error={serversQuery.error}
              onRetry={() => serversQuery.refetch()}
              dataCy="domain-level-servers-error"
            />
          )}
          <TopologyTable<TopologyServer>
            ariaLabel={t("domainLevel.serversTitle")}
            dataCy="domain-level-servers-table"
            rows={servers}
            rowKey={(server) => server.cn}
            isLoading={serversQuery.isFetching}
            emptyText={t("servers.empty")}
            columns={[
              {
                key: "cn",
                title: t("servers.columns.cn"),
                render: (server) => (
                  <Link to={"/servers/" + encodeURIComponent(server.cn)}>
                    {server.cn}
                  </Link>
                ),
              },
              {
                key: "ipamindomainlevel",
                title: t("servers.columns.minLevel"),
              },
              {
                key: "ipamaxdomainlevel",
                title: t("servers.columns.maxLevel"),
              },
            ]}
          />
        </FlexItem>
      </Flex>
    </PageLayout>
  );
};

export default DomainLevel;
