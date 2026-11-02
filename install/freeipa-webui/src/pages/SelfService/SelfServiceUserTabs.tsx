import React from "react";
// PatternFly
import {
  Icon,
  Label,
  PageSection,
  Tab,
  TabTitleText,
  Tabs,
} from "@patternfly/react-core";
import { LockIcon } from "@patternfly/react-icons";
// React Router
import { Navigate, useNavigate } from "react-router";
// Components
import BreadCrumb, { BreadCrumbItem } from "src/components/layouts/BreadCrumb";
import TitleLayout from "src/components/layouts/TitleLayout";
import DataSpinner from "src/components/layouts/DataSpinner";
import { NotFound } from "src/components/errors/PageErrors";
import SelfServiceUserSettings from "src/components/SelfService/SelfServiceUserSettings";
import SelfServiceUserMemberOf from "src/components/SelfService/SelfServiceUserMemberOf";
// i18n
import { useTranslation } from "src/i18n";
// Hooks
import { useUserSettings } from "src/hooks/useUserSettingsData";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { updateBreadCrumbPath } from "src/store/Global/routes-slice";
// Utils
import { UidParams, useSafeParams } from "src/utils/paramsUtils";
import { isOwnUser } from "src/utils/selfServiceUtils";

interface PropsToSelfServiceUserTabs {
  /** "" for the settings tab, else the membership ("group", "role", ...). */
  memberof?: string;
}

/**
 * User details in the self-service profile (`/active-users/:uid` for
 * non-admin identities, the landing page of IPA users). The own entry is
 * editable as far as the ACIs allow and offers the self-service actions;
 * other users are shown read-only. Memberships are read-only.
 */
const SelfServiceUserTabs = (props: PropsToSelfServiceUserTabs) => {
  const { t } = useTranslation("self-service");
  const { uid } = useSafeParams<UidParams>(["uid"]);
  const navigate = useNavigate();
  const dispatch = useAppDispatch();
  const identity = useAppSelector((state) => state.global.identity);
  const isOwn = isOwnUser(identity, uid);

  const breadcrumbItems: BreadCrumbItem[] = React.useMemo(
    () => [
      { name: t("nav:items.users"), url: "/active-users" },
      {
        name: uid,
        url: "/active-users/" + encodeURIComponent(uid),
        isActive: true,
      },
    ],
    [uid, t]
  );
  React.useEffect(() => {
    dispatch(updateBreadCrumbPath(breadcrumbItems));
  }, [breadcrumbItems]);

  const data = useUserSettings(uid, true);
  const activeTab = props.memberof ? "memberof" : "settings";

  if (data.isLoading) {
    return <DataSpinner />;
  }
  // user_show failed (no such user): originalUser comes from the response,
  // `user` (the edited copy) is filled one render later
  if (Object.keys(data.originalUser).length === 0) {
    return data.isFetching ? <DataSpinner /> : <NotFound />;
  }
  if (Object.keys(data.user).length === 0) {
    return <DataSpinner />;
  }

  const isDisabled = data.originalUser.nsaccountlock === true;

  return (
    <>
      <PageSection hasBodyWrapper={false}>
        <BreadCrumb breadcrumbItems={breadcrumbItems} />
        <TitleLayout
          id="self-service-user-title"
          headingLevel="h1"
          preText={t("user.titlePrefix")}
          text={uid}
          icon={
            isDisabled ? (
              <Icon status="info" size="md">
                <LockIcon title={t("user.disabled")} />
              </Icon>
            ) : undefined
          }
        />
        {isOwn && (
          <Label
            color="blue"
            isCompact
            className="pf-v6-u-mt-sm"
            data-cy="self-service-user-own-label"
          >
            {t("user.ownEntry")}
          </Label>
        )}
      </PageSection>
      <PageSection hasBodyWrapper={false} type="tabs" isFilled>
        <Tabs
          activeKey={activeTab}
          onSelect={(_event, key) => {
            const base = "/active-users/" + encodeURIComponent(uid);
            navigate(key === "memberof" ? base + "/memberof_group" : base);
          }}
          variant="secondary"
          isBox
          className="pf-v6-u-ml-lg"
          mountOnEnter
          unmountOnExit
          aria-label={t("user.tabsLabel")}
        >
          <Tab
            data-cy="active-users-tab-settings"
            eventKey="settings"
            title={<TabTitleText>{t("common:labels.settings")}</TabTitleText>}
          >
            <SelfServiceUserSettings
              originalUser={data.originalUser}
              user={data.user}
              onUserChange={data.setUser}
              metadata={data.metadata}
              pwPolicyData={data.pwPolicyData}
              krbPolicyData={data.krbtPolicyData}
              certData={data.certData}
              onRefresh={data.refetch}
              isModified={data.modified}
              isDataLoading={data.isFetching}
              modifiedValues={data.modifiedValues}
              onResetValues={data.resetValues}
              radiusProxyData={data.radiusServers}
              idpData={data.idpServers}
              activeUsersList={data.activeUsersList}
              isOwn={isOwn}
            />
          </Tab>
          <Tab
            data-cy="active-users-tab-memberof"
            eventKey="memberof"
            title={<TabTitleText>{t("user.memberOfTab")}</TabTitleText>}
          >
            <SelfServiceUserMemberOf uid={uid} memberof={props.memberof} />
          </Tab>
        </Tabs>
      </PageSection>
    </>
  );
};

const OwnUserTabs = (props: PropsToSelfServiceUserTabs) => {
  const { uid } = useSafeParams<UidParams>(["uid"]);
  const identity = useAppSelector((state) => state.global.identity);
  if (!identity) return <DataSpinner />;
  if (!isOwnUser(identity, uid)) return <Navigate to="/profile" replace />;
  return <SelfServiceUserTabs {...props} />;
};

export default OwnUserTabs;
