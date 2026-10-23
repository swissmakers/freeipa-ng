import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Dropdown,
  DropdownItem,
  DropdownList,
  Flex,
  JumpLinks,
  JumpLinksItem,
  MenuToggle,
  Sidebar,
  SidebarContent,
  SidebarPanel,
} from "@patternfly/react-core";
import { EllipsisVIcon } from "@patternfly/react-icons";
// Data types
import {
  IDPServer,
  KrbPolicy,
  Metadata,
  PwPolicy,
  RadiusServer,
  User,
} from "src/utils/datatypes/globalDataTypes";
// Layouts
import TabLayout from "src/components/layouts/TabLayout";
import TitleLayout from "src/components/layouts/TitleLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
// Field sections (attributelevelrights-aware, shared with the admin page)
import UsersIdentity from "src/components/UsersSections/UsersIdentity";
import UsersAccountSettings from "src/components/UsersSections/UsersAccountSettings";
import UsersPasswordPolicy from "src/components/UsersSections/UsersPasswordPolicy";
import UsersKerberosTicket from "src/components/UsersSections/UsersKerberosTicket";
import UsersContactSettings from "src/components/UsersSections/UsersContactSettings";
import UsersMailingAddress from "src/components/UsersSections/UsersMailingAddress";
import UsersEmployeeInfo from "src/components/UsersSections/UsersEmployeeInfo";
import UsersMiscInfo from "src/components/UsersSections/UsersMiscInfo";
import UsersAttributesSMB from "src/components/UsersSections/UsersAttributesSMB";
// Modals
import ChangeOwnPasswordModal from "./ChangeOwnPasswordModal";
import AddOwnOtpTokenModal from "./AddOwnOtpTokenModal";
import PasswordExpiryAlert from "./PasswordExpiryAlert";
import IssueNewCertificate from "src/components/modals/CertificateModals/IssueNewCertificate";
// i18n
import { useTranslation } from "src/i18n";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { useSaveUserMutation } from "src/services/rpcUsers";
import { useSelfServiceSubidGenerateMutation } from "src/services/rpcSelfService";
import { describeError, getRpcError } from "src/services/rpcErrors";
// Utils
import { allValues, canWrite, hasPolicyData } from "src/utils/selfServiceUtils";

interface SelfServiceUserSettingsProps {
  originalUser: Partial<User>;
  user: Partial<User>;
  onUserChange: (user: Partial<User>) => void;
  metadata: Metadata;
  pwPolicyData: Partial<PwPolicy>;
  krbPolicyData: Partial<KrbPolicy>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  certData?: any;
  onRefresh: () => void;
  isModified: boolean;
  isDataLoading?: boolean;
  modifiedValues: () => Partial<User>;
  onResetValues: () => void;
  radiusProxyData: RadiusServer[];
  idpData: IDPServer[];
  activeUsersList: Partial<User>[];
  /** The page shows the logged-in user (actions are only offered then). */
  isOwn: boolean;
}

type SectionId =
  | "identity"
  | "account"
  | "passwordPolicy"
  | "kerberosTicket"
  | "contact"
  | "mailing"
  | "employee"
  | "misc"
  | "smb";

/**
 * Settings tab of a user in the self-service profile. Every field follows
 * the `attributelevelrights` of `user_show --rights` (the shared field
 * sections render attributes the user may not write as read-only), so the
 * same page edits the own entry and shows other users read-only. Actions
 * are those legacy offers in self-service for the own entry only
 * (`self_service_other_user_evaluator`): change password (current password
 * and OTP), add OTP token (reduced adder and QR code), request a
 * certificate and auto-assign subordinate IDs.
 */
const SelfServiceUserSettings = (props: SelfServiceUserSettingsProps) => {
  const { t } = useTranslation("self-service");
  const dispatch = useAppDispatch();
  useUpdateRoute({ pathname: "active-users", noBreadcrumb: true });

  const caIsEnabled = useAppSelector((state) => state.global.caIsEnabled);
  const [saveUser, { isLoading: isSaving }] = useSaveUserMutation();
  const [generateSubids] = useSelfServiceSubidGenerateMutation();

  const [isActionsOpen, setIsActionsOpen] = React.useState(false);
  const [modal, setModal] = React.useState<
    "none" | "password" | "otp" | "certificate"
  >("none");

  const uid = props.user.uid ?? "";
  const rights = props.originalUser.attributelevelrights as
    | Record<string, string>
    | undefined;
  const hasWritableAttribute =
    !!rights &&
    Object.entries(rights).some(
      ([attribute, value]) =>
        value.includes("w") &&
        attribute !== "userpassword" &&
        attribute !== "krbprincipalkey"
    );
  const hasSubid = allValues(props.originalUser.memberof_subid).length > 0;

  const showPasswordPolicy = hasPolicyData(
    props.pwPolicyData as Record<string, unknown>
  );
  const showKerberosTicket = hasPolicyData(
    props.krbPolicyData as Record<string, unknown>
  );

  const alertError = (name: string, message: string) =>
    dispatch(addAlert({ name, title: message, variant: "danger" }));

  const onRevert = () => {
    props.onUserChange(props.originalUser);
    dispatch(
      addAlert({
        name: "self-service-user-reverted",
        title: t("user.reverted"),
        variant: "success",
      })
    );
  };

  const onSave = () => {
    const changes = props.modifiedValues();
    changes.uid = uid;
    saveUser(changes).then((response) => {
      if ("error" in response) {
        alertError(
          "self-service-user-save-error",
          describeError(response.error)
        );
        return;
      }
      const rpcError = getRpcError(response.data);
      if (rpcError) {
        alertError("self-service-user-save-error", rpcError.message);
        return;
      }
      dispatch(
        addAlert({
          name: "self-service-user-saved",
          title: t("user.saved", { uid }),
          variant: "success",
        })
      );
      props.onResetValues();
    });
  };

  const onGenerateSubids = () => {
    generateSubids(uid).then((response) => {
      if ("error" in response) {
        alertError("self-service-subid-error", describeError(response.error));
        return;
      }
      dispatch(
        addAlert({
          name: "self-service-subid-generated",
          title: response.data.result.summary || t("user.subidGenerated"),
          variant: "success",
        })
      );
      props.onRefresh();
    });
  };

  const actionItems = [
    <DropdownItem
      key="change-password"
      data-cy="user-tab-settings-kebab-change-password"
      isDisabled={!canWrite(rights, "userpassword")}
      onClick={() => setModal("password")}
    >
      {t("user.actions.changePassword")}
    </DropdownItem>,
    <DropdownItem
      key="add-otp-token"
      data-cy="user-tab-settings-kebab-add-otp-token"
      onClick={() => setModal("otp")}
    >
      {t("user.actions.addOtpToken")}
    </DropdownItem>,
  ];
  if (caIsEnabled) {
    actionItems.push(
      <DropdownItem
        key="new-certificate"
        data-cy="user-tab-settings-kebab-new-certificate"
        onClick={() => setModal("certificate")}
      >
        {t("user.actions.newCertificate")}
      </DropdownItem>
    );
  }
  actionItems.push(
    <DropdownItem
      key="auto-assign-subordinate-ids"
      data-cy="user-tab-settings-kebab-auto-assign-subordinate-ids"
      isDisabled={hasSubid}
      onClick={onGenerateSubids}
    >
      {t("user.actions.autoAssignSubids")}
    </DropdownItem>
  );

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <Button
          data-cy="user-tab-settings-button-refresh"
          variant="secondary"
          onClick={props.onRefresh}
          isDisabled={props.isDataLoading}
        >
          {t("common:actions.refresh")}
        </Button>
      ),
    },
    {
      key: 1,
      element: (
        <Button
          data-cy="user-tab-settings-button-revert"
          variant="secondary"
          isDisabled={!props.isModified || isSaving}
          onClick={onRevert}
        >
          {t("common:actions.revert")}
        </Button>
      ),
    },
    {
      key: 2,
      element: (
        <Button
          data-cy="user-tab-settings-button-save"
          variant="primary"
          isDisabled={!props.isModified || isSaving}
          isLoading={isSaving}
          onClick={onSave}
        >
          {t("common:actions.save")}
        </Button>
      ),
    },
  ];
  if (props.isOwn) {
    toolbarItems.push({
      key: 3,
      element: (
        <Dropdown
          data-cy="user-tab-settings-kebab-dropdown"
          isOpen={isActionsOpen}
          onOpenChange={setIsActionsOpen}
          onSelect={() => setIsActionsOpen(false)}
          popperProps={{ direction: "up", position: "right" }}
          toggle={(toggleRef) => (
            <MenuToggle
              ref={toggleRef}
              data-cy="user-tab-settings-kebab"
              variant="plain"
              aria-label={t("user.actions.label")}
              isExpanded={isActionsOpen}
              isDisabled={uid === ""}
              onClick={() => setIsActionsOpen(!isActionsOpen)}
              icon={<EllipsisVIcon />}
            />
          )}
        >
          <DropdownList>{actionItems}</DropdownList>
        </Dropdown>
      ),
    });
  }

  const sectionTitle: Record<SectionId, string> = {
    identity: t("user.sections.identity"),
    account: t("user.sections.account"),
    passwordPolicy: t("user.sections.passwordPolicy"),
    kerberosTicket: t("user.sections.kerberosTicket"),
    contact: t("user.sections.contact"),
    mailing: t("user.sections.mailing"),
    employee: t("user.sections.employee"),
    misc: t("user.sections.misc"),
    smb: t("user.sections.smb"),
  };

  const sectionContent: Record<SectionId, React.ReactNode> = {
    identity: (
      <UsersIdentity
        user={props.user}
        onUserChange={props.onUserChange}
        metadata={props.metadata}
      />
    ),
    account: (
      <UsersAccountSettings
        user={props.user}
        onUserChange={props.onUserChange}
        metadata={props.metadata}
        onRefresh={props.onRefresh}
        radiusProxyConf={props.radiusProxyData}
        idpConf={props.idpData}
        certData={props.certData}
        from="active-users"
      />
    ),
    passwordPolicy: <UsersPasswordPolicy pwdPolicyData={props.pwPolicyData} />,
    kerberosTicket: <UsersKerberosTicket krbPolicyData={props.krbPolicyData} />,
    contact: (
      <UsersContactSettings
        user={props.user}
        onUserChange={props.onUserChange}
        metadata={props.metadata}
      />
    ),
    mailing: (
      <UsersMailingAddress
        user={props.user}
        onUserChange={props.onUserChange}
        metadata={props.metadata}
      />
    ),
    employee: (
      <UsersEmployeeInfo
        user={props.user}
        onUserChange={props.onUserChange}
        metadata={props.metadata}
        activeUsersList={props.activeUsersList}
      />
    ),
    misc: (
      <UsersMiscInfo
        user={props.user}
        onUserChange={props.onUserChange}
        metadata={props.metadata}
      />
    ),
    smb: (
      <UsersAttributesSMB
        user={props.user}
        onUserChange={props.onUserChange}
        metadata={props.metadata}
      />
    ),
  };

  const sections: SectionId[] = [
    "identity",
    "account",
    ...(showPasswordPolicy ? (["passwordPolicy"] as SectionId[]) : []),
    ...(showKerberosTicket ? (["kerberosTicket"] as SectionId[]) : []),
    "contact",
    "mailing",
    "employee",
    "misc",
    "smb",
  ];
  const anchor = (section: SectionId) => "self-service-user-" + section;

  return (
    <TabLayout id="settings-page" toolbarItems={toolbarItems}>
      {props.isOwn && (
        <PasswordExpiryAlert
          expiration={props.originalUser.krbpasswordexpiration}
          onChangePassword={
            canWrite(rights, "userpassword")
              ? () => setModal("password")
              : undefined
          }
        />
      )}
      {!hasWritableAttribute && (
        <Alert
          variant="info"
          isInline
          isPlain
          title={t("user.readOnly")}
          className="pf-v6-u-mb-md"
          data-cy="user-tab-settings-read-only"
        />
      )}
      <Sidebar isPanelRight>
        <SidebarPanel variant="sticky">
          <JumpLinks
            isVertical
            label={t("user.jumpTo")}
            scrollableSelector="#settings-page"
            expandable={{ default: "expandable", md: "nonExpandable" }}
          >
            {sections.map((section) => (
              <JumpLinksItem key={section} href={"#" + anchor(section)}>
                {sectionTitle[section]}
              </JumpLinksItem>
            ))}
          </JumpLinks>
        </SidebarPanel>
        <SidebarContent className="pf-v6-u-mr-xl">
          <Flex direction={{ default: "column" }} flex={{ default: "flex_1" }}>
            {sections.map((section) => (
              <React.Fragment key={section}>
                <TitleLayout
                  headingLevel="h2"
                  id={anchor(section)}
                  text={sectionTitle[section]}
                />
                {sectionContent[section]}
              </React.Fragment>
            ))}
          </Flex>
        </SidebarContent>
      </Sidebar>
      {props.isOwn && (
        <>
          <ChangeOwnPasswordModal
            uid={uid}
            isOpen={modal === "password"}
            onClose={() => setModal("none")}
          />
          <AddOwnOtpTokenModal
            uid={uid}
            isOpen={modal === "otp"}
            setIsOpen={(isOpen) => setModal(isOpen ? "otp" : "none")}
            onClose={() => setModal("none")}
            onRefresh={props.onRefresh}
          />
          {/* mounted when opened: it loads the CAs and profiles */}
          {caIsEnabled && modal === "certificate" && (
            <IssueNewCertificate
              isOpen
              onClose={() => setModal("none")}
              id={uid}
              showPrincipalFields={false}
              onRefresh={props.onRefresh}
              principal={uid}
            />
          )}
        </>
      )}
    </TabLayout>
  );
};

export default SelfServiceUserSettings;
