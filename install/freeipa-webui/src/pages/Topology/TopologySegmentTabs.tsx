/**
 * A topology segment (legacy topologysegment details facet), reached from
 * the segments of a suffix or from the topology graph.
 */
import React from "react";
// PatternFly
import { PageSection, Tab, Tabs, TabTitleText } from "@patternfly/react-core";
// Router
import { useNavigate } from "react-router";
// Layouts
import TitleLayout from "src/components/layouts/TitleLayout";
import BreadCrumb from "src/components/layouts/BreadCrumb/BreadCrumb";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useTopologySegmentShowQuery } from "src/services/rpcTopology";
// Utils
import { useSafeParams } from "src/utils/paramsUtils";
// Pages
import TopologySegmentSettings from "./TopologySegmentSettings";
import {
  isNotFound,
  TopologyLoadError,
  TopologyPageSpinner,
} from "./TopologyPageStates";

const PATHNAME = "topology-suffixes";

const TopologySegmentTabs = () => {
  const { t } = useTranslation("topology-replication");
  const navigate = useNavigate();
  const { topologysuffixcn, cn } = useSafeParams<{
    topologysuffixcn: string;
    cn: string;
  }>(["topologysuffixcn", "cn"]);
  useUpdateRoute({ pathname: PATHNAME, noBreadcrumb: true });

  const query = useTopologySegmentShowQuery({ suffix: topologysuffixcn, cn });
  const suffixUrl = `/${PATHNAME}/${encodeURIComponent(topologysuffixcn)}`;

  if (query.isLoading) return <TopologyPageSpinner />;

  if (query.error && !query.data) {
    return (
      <TopologyLoadError
        error={query.error}
        isNotFound={isNotFound(query.error)}
        notFoundText={t("segment.notFound", {
          name: cn,
          suffix: topologysuffixcn,
        })}
        title={t("segment.loadFailed", { name: cn })}
        backLink={suffixUrl}
        backText={t("segment.backToSuffix", { suffix: topologysuffixcn })}
      />
    );
  }

  return (
    <>
      <PageSection hasBodyWrapper={false}>
        <BreadCrumb
          breadcrumbItems={[
            { name: t("suffixes.title"), url: `/${PATHNAME}` },
            { name: topologysuffixcn, url: suffixUrl },
            {
              name: cn,
              url: `${suffixUrl}/segments/${encodeURIComponent(cn)}`,
              isActive: true,
            },
          ]}
        />
        <TitleLayout
          id="topology-segment-title"
          headingLevel="h1"
          preText={t("segment.preText")}
          text={cn}
        />
      </PageSection>
      <PageSection hasBodyWrapper={false} type="tabs" isFilled>
        <Tabs
          activeKey="settings"
          variant="secondary"
          isBox
          className="pf-v6-u-ml-lg"
          aria-label={t("segment.tabsLabel")}
        >
          <Tab
            eventKey="settings"
            title={<TabTitleText>{t("segment.tabs.settings")}</TabTitleText>}
            data-cy="topology-segment-tab-settings"
          >
            {query.data && (
              <TopologySegmentSettings
                segment={query.data.entry}
                fetchedAt={query.fulfilledTimeStamp}
                rights={query.data.rights}
                isFetching={query.isFetching}
                onRefresh={() => void query.refetch()}
                onDeleted={() => navigate(suffixUrl)}
              />
            )}
          </Tab>
        </Tabs>
      </PageSection>
    </>
  );
};

export default TopologySegmentTabs;
