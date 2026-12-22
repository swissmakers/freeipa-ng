import React from "react";
// PatternFly
import { PageSection, Tabs, Tab, TabTitleText } from "@patternfly/react-core";
// React Router DOM
import { useNavigate, useSearchParams } from "react-router";
// Components
import HostsSettings from "./HostsSettings";
import HostsMemberOf from "./HostsMemberOf";
import HostsManagedBy from "./HostsManagedBy";

// Layouts
import CopyButton from "src/components/CopyButton";
import { useTranslation } from "src/i18n";
import DataSpinner from "src/components/layouts/DataSpinner";
import BreadCrumb, { BreadCrumbItem } from "src/components/layouts/BreadCrumb";
// Data types
import { Host } from "src/utils/datatypes/globalDataTypes";
// Hooks
import { useHostSettings } from "src/hooks/useHostSettingsData";
import useContextualHelpTopic from "src/hooks/useContextualHelpTopic";
import {
  closeHelpPanel,
  setHelpTopic,
  toggleHelpPanel,
} from "src/store/Global/contextual-help-slice";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { updateBreadCrumbPath } from "src/store/Global/routes-slice";
import { partialHostToHost } from "src/utils/hostUtils";
// Navigation
import { NotFound } from "src/components/errors/PageErrors";
import { useSafeParams } from "src/utils/paramsUtils";

type HostsParams = {
  fqdn: string;
};

const HostsTabs = ({ section }: { section: string }) => {
  const { fqdn } = useSafeParams<HostsParams>(["fqdn"]);
  const navigate = useNavigate();
  const dispatch = useAppDispatch();
  useContextualHelpTopic("hosts-settings");

  const { t } = useTranslation();
  const hostId = fqdn;
  const ca = useAppSelector((state) => state.global.caIsEnabled);
  const [params, setParams] = useSearchParams();
  const pane = params.get("panel");
  const breadcrumbItems: BreadCrumbItem[] = React.useMemo(
    () => [
      { name: t("nav:items.hosts"), url: "/hosts" },
      { name: fqdn, url: "/hosts/" + fqdn, isActive: true },
    ],
    [fqdn, t]
  );
  React.useEffect(() => {
    dispatch(updateBreadCrumbPath(breadcrumbItems));
  }, [dispatch, breadcrumbItems]);

  // - Close links panel when tab section is changed
  React.useEffect(() => {
    dispatch(closeHelpPanel());
  }, [section, dispatch]);

  // Data loaded from DB
  const hostSettingsData = useHostSettings(fqdn);

  // Tab
  const activeTabKey =
    section === "managedby"
      ? "managedby"
      : section?.startsWith("memberof")
        ? "memberof_hostgroup"
        : pane === "keytab" || (ca && pane === "certificates")
          ? pane
          : "settings";

  const handleTabClick = (
    _event: React.MouseEvent<HTMLElement, MouseEvent>,
    tabIndex: number | string
  ) => {
    const tabIdx = tabIndex.toString();
    if (tabIdx === "certificates" || tabIdx === "keytab") {
      if (section === "settings") setParams({ panel: tabIdx });
      else navigate("/hosts/" + hostId + "?panel=" + tabIdx);
    } else if (tabIndex === "settings") {
      navigate("/hosts/" + hostId);
    } else if (tabIdx.startsWith("memberof")) {
      if (tabIdx === "memberof") {
        navigate("/hosts/" + hostId + "/" + tabIdx + "_hostgroup");
      } else {
        navigate("/hosts/" + hostId + "/" + tabIdx);
      }
    } else if (tabIndex === "managedby") {
      navigate("/hosts/" + hostId + "/managedby_host");
    }
  };

  if (
    hostSettingsData.isLoading ||
    !hostSettingsData.host ||
    (!hostSettingsData.host.fqdn && hostSettingsData.originalHost.fqdn)
  ) {
    return <DataSpinner />;
  }

  // Show the 'NotFound' page if the host is not found
  if (
    !hostSettingsData.isLoading &&
    Object.keys(hostSettingsData.host).length === 0
  ) {
    return <NotFound />;
  }

  const host = hostSettingsData.host;

  return (
    <>
      <PageSection hasBodyWrapper={false}>
        <BreadCrumb breadcrumbItems={breadcrumbItems} />
        <div className="ipa-value">
          <h1>{hostId}</h1>
          <CopyButton value={hostId} label={t("actions.copy") + " " + hostId} />
        </div>
      </PageSection>
      <PageSection hasBodyWrapper={false} type="tabs" isFilled>
        <Tabs
          activeKey={activeTabKey}
          onSelect={handleTabClick}
          className="ipa-tabs"
          mountOnEnter
          unmountOnExit
        >
          <Tab
            eventKey={"settings"}
            name="settings-details"
            title={<TabTitleText>{t("workspace.overview")}</TabTitleText>}
          ></Tab>
          <Tab
            eventKey={"memberof_hostgroup"}
            name="memberof-details"
            title={<TabTitleText>{t("workspace.memberships")}</TabTitleText>}
          >
            <HostsMemberOf
              host={partialHostToHost(host)}
              tabSection={section}
            />
          </Tab>
          <Tab
            eventKey={"managedby"}
            name="managedby-details"
            title={<TabTitleText>{t("workspace.management")}</TabTitleText>}
          >
            <HostsManagedBy host={host as Host} />
          </Tab>
          {ca && (
            <Tab
              eventKey="certificates"
              title={<TabTitleText>{t("nav:items.certificates")}</TabTitleText>}
            />
          )}
          <Tab
            eventKey="keytab"
            title={<TabTitleText>{t("misc-config:host.keytab")}</TabTitleText>}
          />
        </Tabs>
        {activeTabKey !== "memberof_hostgroup" &&
          activeTabKey !== "managedby" && (
            <HostsSettings
              panel={activeTabKey}
              host={host}
              originalHost={hostSettingsData.originalHost}
              metadata={hostSettingsData.metadata}
              certData={hostSettingsData.certData}
              onHostChange={hostSettingsData.setHost}
              isDataLoading={hostSettingsData.isFetching}
              onRefresh={hostSettingsData.refetch}
              isModified={hostSettingsData.modified}
              onResetValues={hostSettingsData.resetValues}
              modifiedValues={hostSettingsData.modifiedValues}
              changeFromPage={(page) => dispatch(setHelpTopic(page))}
              onOpenContextualPanel={() => dispatch(toggleHelpPanel())}
            />
          )}
      </PageSection>
    </>
  );
};

export default HostsTabs;
