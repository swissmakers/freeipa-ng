import { Button } from "@patternfly/react-core";
import { KeyIcon } from "@patternfly/react-icons";
import ChangeOwnPasswordModal from "src/components/SelfService/ChangeOwnPasswordModal";
import { canWrite, firstValue } from "src/utils/selfServiceUtils";
import React from "react";
// PatternFly
import {
  Icon,
  PageSection,
  Tab,
  TabTitleText,
  Tabs,
} from "@patternfly/react-core";
import { LockIcon } from "@patternfly/react-icons";
// React Router
import { Navigate, useNavigate, useSearchParams } from "react-router";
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

const SelfServiceUserTabs = (props: PropsToSelfServiceUserTabs) => {
  const { t } = useTranslation("self-service");
  const { uid } = useSafeParams<UidParams>(["uid"]);
  const navigate = useNavigate();
  const dispatch = useAppDispatch();
  const identity = useAppSelector((state) => state.global.identity);
  const isOwn = isOwnUser(identity, uid);

  const breadcrumbItems: BreadCrumbItem[] = React.useMemo(
    () => [
      ...(isOwn ? [] : [{ name: t("nav:items.users"), url: "/active-users" }]),
      {
        name: uid,
        url: "/active-users/" + encodeURIComponent(uid),
        isActive: true,
      },
    ],
    [uid, t, isOwn]
  );
  React.useEffect(() => {
    dispatch(updateBreadCrumbPath(breadcrumbItems));
  }, [breadcrumbItems]);

  const [passwordOpen, setPasswordOpen] = React.useState(false);
  const data = useUserSettings(uid, true);
  const [params] = useSearchParams();
  const activeTab = props.memberof
    ? "memberof"
    : params.get("panel") === "security"
      ? "security"
      : "settings";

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
      <PageSection
        hasBodyWrapper={false}
        data-cy={isOwn ? "self-service-user-own-label" : undefined}
      >
        {!isOwn && <BreadCrumb breadcrumbItems={breadcrumbItems} />}
        <div className="ipa-page-heading">
          <div className="ipa-profile-id">
            {isOwn && (
              <span aria-hidden="true" className="ipa-avatar">
                {firstValue(data.originalUser.givenname || uid)
                  .slice(0, 1)
                  .toUpperCase()}
                {firstValue(data.originalUser.sn).slice(0, 1).toUpperCase()}
              </span>
            )}
            <div>
              <TitleLayout
                id="self-service-user-title"
                headingLevel="h1"
                preText={isOwn ? undefined : t("user.titlePrefix")}
                text={
                  isOwn
                    ? firstValue(data.originalUser.displayname) ||
                      firstValue(data.originalUser.cn) ||
                      uid
                    : uid
                }
                icon={
                  isDisabled ? (
                    <Icon status="info" size="md">
                      <LockIcon title={t("user.disabled")} />
                    </Icon>
                  ) : undefined
                }
              />
              {isOwn && (
                <small>
                  {[uid, firstValue(data.originalUser.mail)]
                    .filter(Boolean)
                    .join(" · ")}
                </small>
              )}
            </div>
          </div>
          {isOwn && (
            <Button
              data-cy="user-tab-settings-change-password"
              variant="primary"
              icon={<KeyIcon />}
              isDisabled={
                !canWrite(
                  data.originalUser.attributelevelrights as
                    | Record<string, string>
                    | undefined,
                  "userpassword"
                )
              }
              onClick={() => setPasswordOpen(true)}
            >
              {t("user.actions.changePassword")}
            </Button>
          )}
        </div>
        {isOwn && passwordOpen && (
          <ChangeOwnPasswordModal
            uid={uid}
            isOpen
            onClose={() => setPasswordOpen(false)}
          />
        )}
      </PageSection>
      <PageSection hasBodyWrapper={false} type="tabs" isFilled>
        <Tabs
          activeKey={activeTab}
          onSelect={(_event, key) => {
            const base = "/active-users/" + encodeURIComponent(uid);
            navigate(
              key === "memberof"
                ? base + "/memberof_group"
                : key === "security"
                  ? base + "?panel=security"
                  : base
            );
          }}
          className="ipa-tabs"
          mountOnEnter
          unmountOnExit
          aria-label={t("user.tabsLabel")}
        >
          <Tab
            data-cy="active-users-tab-settings"
            eventKey="settings"
            title={<TabTitleText>{t("common:workspace.profile")}</TabTitleText>}
          ></Tab>
          <Tab
            data-cy="active-users-tab-memberof"
            eventKey="memberof"
            title={
              <TabTitleText>{t("common:workspace.memberships")}</TabTitleText>
            }
          >
            <SelfServiceUserMemberOf uid={uid} memberof={props.memberof} />
          </Tab>
          <Tab
            eventKey="security"
            title={
              <TabTitleText>{t("common:workspace.security")}</TabTitleText>
            }
          />
        </Tabs>
        {activeTab !== "memberof" && (
          <SelfServiceUserSettings
            security={activeTab === "security"}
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
        )}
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
