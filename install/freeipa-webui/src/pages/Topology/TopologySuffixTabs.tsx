/**
 * A topology suffix (legacy facet groups "segments" and "settings"): the
 * segments of the suffix (default tab, like the legacy UI) and its settings.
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
import { useTopologySuffixShowQuery } from "src/services/rpcTopology";
// Utils
import { useSafeParams } from "src/utils/paramsUtils";
// Pages
import TopologySegments from "./TopologySegments";
import TopologySuffixSettings from "./TopologySuffixSettings";
import {
  isNotFound,
  TopologyLoadError,
  TopologyPageSpinner,
} from "./TopologyPageStates";

const PATHNAME = "topology-suffixes";

type TopologySuffixSection = "segments" | "settings";

const TopologySuffixTabs = ({
  section,
}: {
  section: TopologySuffixSection;
}) => {
  const { t } = useTranslation("topology-replication");
  const { topologysuffixcn } = useSafeParams<{ topologysuffixcn: string }>([
    "topologysuffixcn",
  ]);
  const navigate = useNavigate();
  useUpdateRoute({ pathname: PATHNAME, noBreadcrumb: true });

  const query = useTopologySuffixShowQuery(topologysuffixcn);
  const base = `/${PATHNAME}/${encodeURIComponent(topologysuffixcn)}`;

  const onSelect = (
    _event: React.MouseEvent<HTMLElement, MouseEvent>,
    key: number | string
  ) => {
    navigate(key === "settings" ? `${base}/settings` : base);
  };

  if (query.isLoading) return <TopologyPageSpinner />;

  if (query.error && !query.data) {
    return (
      <TopologyLoadError
        error={query.error}
        notFoundText={t("suffix.notFound", { name: topologysuffixcn })}
        title={t("suffix.loadFailed", { name: topologysuffixcn })}
        backLink={`/${PATHNAME}`}
        backText={t("suffixes.title")}
        isNotFound={isNotFound(query.error)}
      />
    );
  }

  return (
    <>
      <PageSection hasBodyWrapper={false}>
        <BreadCrumb
          breadcrumbItems={[
            { name: t("suffixes.title"), url: `/${PATHNAME}` },
            { name: topologysuffixcn, url: base, isActive: true },
          ]}
        />
        <TitleLayout
          id="topology-suffix-title"
          headingLevel="h1"
          preText={t("suffix.preText")}
          text={topologysuffixcn}
        />
      </PageSection>
      <PageSection hasBodyWrapper={false} type="tabs" isFilled>
        <Tabs
          activeKey={section}
          onSelect={onSelect}
          variant="secondary"
          isBox
          className="pf-v6-u-ml-lg"
          mountOnEnter
          unmountOnExit
          aria-label={t("suffix.tabsLabel")}
        >
          <Tab
            eventKey="segments"
            title={<TabTitleText>{t("suffix.tabs.segments")}</TabTitleText>}
            data-cy="topology-suffixes-tab-segments"
          >
            <TopologySegments suffix={topologysuffixcn} />
          </Tab>
          <Tab
            eventKey="settings"
            title={<TabTitleText>{t("suffix.tabs.settings")}</TabTitleText>}
            data-cy="topology-suffixes-tab-settings"
          >
            {query.data && (
              <TopologySuffixSettings
                suffix={query.data.entry}
                rights={query.data.rights}
                isFetching={query.isFetching}
                onRefresh={() => void query.refetch()}
              />
            )}
          </Tab>
        </Tabs>
      </PageSection>
    </>
  );
};

export default TopologySuffixTabs;
