import React from "react";
// PatternFly
import { PageSection, Tab, Tabs, TabTitleText } from "@patternfly/react-core";
// React Router
import { useNavigate } from "react-router";
// Components
import DetailsHeader from "src/components/AutomountSelinux/DetailsHeader";
import {
  ErrorState,
  isNotFoundError,
  LoadingState,
  NotFoundState,
} from "src/components/AutomountSelinux/States";
import AutomountKeysList from "src/pages/AutomountLocations/AutomountKeysList";
import AutomountMapSettings from "src/pages/AutomountLocations/AutomountMapSettings";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
import useContextualHelpTopic from "src/hooks/useContextualHelpTopic";
// RPC
import { useAutomountMapShowQuery } from "src/services/rpcAutomount";
// Utils
import { useSafeParams } from "src/utils/paramsUtils";
import { locationUrl, mapUrl } from "src/utils/automountUtils";
// i18n
import { useTranslation } from "src/i18n";

type AutomountMapSection = "keys" | "settings";

type MapParams = { cn: string; mapname: string };

interface PropsToAutomountMapTabs {
  section: AutomountMapSection;
}

/**
 * Automount map details (legacy facet groups "automountkey" and
 * "settings"): its keys (default) and the identity settings.
 */
const AutomountMapTabs = (props: PropsToAutomountMapTabs) => {
  const { t } = useTranslation("automount-selinux");
  const { cn, mapname } = useSafeParams<MapParams>(["cn", "mapname"]);
  const navigate = useNavigate();

  useUpdateRoute({ pathname: "automount-locations", noBreadcrumb: true });
  useContextualHelpTopic("automount-maps-settings");

  const mapQuery = useAutomountMapShowQuery({ location: cn, map: mapname });

  const breadcrumbs = [
    { name: t("automount.locations.title"), url: "/automount-locations" },
    { name: cn, url: locationUrl(cn) },
    { name: mapname, url: mapUrl(cn, mapname), isActive: true },
  ];

  if (mapQuery.isLoading) {
    return <LoadingState />;
  }
  if (mapQuery.isError && isNotFoundError(mapQuery.error)) {
    return (
      <NotFoundState
        name={mapname}
        backTo={locationUrl(cn)}
        backLabel={t("automount.map.backToLocation", { name: cn })}
      />
    );
  }

  const onSelect = (
    _event: React.MouseEvent<HTMLElement, MouseEvent>,
    key: number | string
  ) => {
    navigate(mapUrl(cn, mapname, key === "settings" ? "settings" : undefined));
  };

  return (
    <>
      <DetailsHeader
        breadcrumbs={breadcrumbs}
        titleId="automount-map-title"
        titlePrefix={t("automount.map.titlePrefix")}
        title={mapname}
      />
      {mapQuery.isError && (
        <PageSection hasBodyWrapper={false}>
          <ErrorState
            title={t("automount.map.loadError", { name: mapname })}
            error={mapQuery.error}
            dataCy="automount-map-error"
            onRetry={mapQuery.refetch}
          />
        </PageSection>
      )}
      <PageSection hasBodyWrapper={false} type="tabs" isFilled>
        <Tabs
          activeKey={props.section}
          onSelect={onSelect}
          variant="secondary"
          isBox
          className="pf-v6-u-ml-lg"
          mountOnEnter
          unmountOnExit
          aria-label={t("automount.map.tabsLabel")}
        >
          <Tab
            eventKey="keys"
            data-cy="automount-map-tab-keys"
            title={<TabTitleText>{t("automount.map.tabs.keys")}</TabTitleText>}
          >
            <AutomountKeysList location={cn} map={mapname} />
          </Tab>
          <Tab
            eventKey="settings"
            data-cy="automount-map-tab-settings"
            title={
              <TabTitleText>{t("automount.map.tabs.settings")}</TabTitleText>
            }
          >
            {mapQuery.data && (
              <AutomountMapSettings
                location={cn}
                map={mapQuery.data}
                isFetching={mapQuery.isFetching}
                onRefresh={mapQuery.refetch}
              />
            )}
          </Tab>
        </Tabs>
      </PageSection>
    </>
  );
};

export default AutomountMapTabs;
