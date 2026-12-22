import { RedoIcon } from "@patternfly/react-icons";
import React, { useState } from "react";
// PatternFly
import { Button, Content, DropdownItem, Flex } from "@patternfly/react-core";
// Data types
import { Host, Metadata } from "src/utils/datatypes/globalDataTypes";
// Redux
import { useAppDispatch } from "src/store/hooks";
// Hooks
import { addAlert } from "src/store/Global/alerts-slice";
// Errors
import { FetchBaseQueryError } from "@reduxjs/toolkit/query";
import { SerializedError } from "@reduxjs/toolkit";
import useApiError from "src/hooks/useApiError";
import ModalErrors from "src/components/errors/ModalErrors";
// Modals
import HostSetPassword from "src/components/modals/HostModals/HostSetPassword";
import IssueNewCertificate from "src/components/modals/CertificateModals/IssueNewCertificate";
import ConfirmationModal from "src/components/modals/ConfirmationModal";
// Layouts
import { useTranslation } from "src/i18n";
import TitleLayout from "src/components/layouts/TitleLayout";
import KebabLayout from "src/components/layouts/KebabLayout";
import ModalWithFormLayout from "src/components/layouts/ModalWithFormLayout";
import TabLayout from "src/components/layouts/TabLayout";
// Field sections
import HostSettings from "src/components/HostsSections/HostSettings";
import Enrollment from "src/components/HostsSections/Enrollment";
import HostCertificate from "src/components/HostsSections/HostCertificate";
import AllowedRetrieveKeytab from "src/components/HostsSections/AllowedRetrieveKeytab";
import AllowedCreateKeytab from "src/components/HostsSections/AllowedCreateKeytab";
// RPC
import { describeError, getRpcError } from "src/services/rpcErrors";
import {
  useSaveHostMutation,
  useAutoMemberRebuildHostsMutation,
  useUnprovisionHostMutation,
} from "src/services/rpcHosts";

interface PropsToHostsSettings {
  panel: "settings" | "certificates" | "keytab";
  host: Partial<Host>;
  originalHost: Partial<Host>;
  metadata: Metadata;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  certData: any;
  onHostChange: (host: Partial<Host>) => void;
  onRefresh: () => void;
  isModified: boolean;
  isDataLoading?: boolean;
  modifiedValues: () => Partial<Host>;
  onResetValues: () => void;
  changeFromPage: (from: string) => void;
  onOpenContextualPanel: () => void;
}

const HostsSettings = (props: PropsToHostsSettings) => {
  const { t } = useTranslation("misc-config");
  const dispatch = useAppDispatch();
  const modalErrors = useApiError([]);

  // API save the host
  const [saveHost, { isLoading: isSaving }] = useSaveHostMutation();

  // Automember rebuild command
  const [executeAutoMemberRebuild] = useAutoMemberRebuildHostsMutation();

  const [executeUnprovisionHost] = useUnprovisionHostMutation();

  // Update page to show correct links info in Contextual panel
  React.useEffect(() => {
    props.changeFromPage("hosts-settings");
  }, [props.changeFromPage]);

  // Kebab
  const [isKebabOpen, setIsKebabOpen] = useState(false);

  // 'Set password' option
  const [isPasswordModalOpen, setIsPasswordModalOpen] = useState(false);

  // 'Rebuild auto membership' modal
  const [isMembershipModalOpen, setIsMembershipModalOpen] = useState(false);

  // 'Add certificate' modal
  const [isCertModalOpen, setIsCertModalOpen] = useState(false);
  const onCloseCertModal = () => {
    setIsCertModalOpen(false);
  };

  // Unprovision host modal
  const [modalSpinning, setModalSpinning] = React.useState(false);
  const [isUnprovisionHostModalOpen, setIsUnprovisionHostModalOpen] =
    React.useState(false);

  const onCloseUnprovisionHostModal = () => {
    setIsUnprovisionHostModalOpen(false);
  };

  const unprovisionHostModalActions = [
    <Button
      data-cy="modal-button-unprovision"
      key="unprov-host"
      variant="danger"
      type="submit"
      form="unprovision-host-form"
      isDisabled={modalSpinning}
      isLoading={modalSpinning}
      spinnerAriaValueText="Unprovisioning"
      spinnerAriaLabelledBy="Unprovisioning"
      spinnerAriaLabel="Unprovisioning"
    >
      {t("host.unprovision")}
    </Button>,
    <Button
      data-cy="modal-button-cancel"
      key="cancel"
      variant="link"
      onClick={onCloseUnprovisionHostModal}
    >
      {t("common:actions.cancel")}
    </Button>,
  ];

  const onUnprovisionHost = (host: string) => {
    if (host === "") {
      return;
    }
    setModalSpinning(true);

    executeUnprovisionHost(host).then((result) => {
      if ("data" in result) {
        const disableError = result.data?.error as
          | FetchBaseQueryError
          | SerializedError;

        if (disableError) {
          // alert: error
          let error: string | undefined = "";
          if ("error" in disableError) {
            error = disableError.error;
          } else if ("message" in disableError) {
            error = disableError.message;
          }

          dispatch(
            addAlert({
              name: "unprovision-error",
              title: error || "Error when unprovisioning host",
              variant: "danger",
            })
          );
        } else {
          // alert: success
          dispatch(
            addAlert({
              name: "unprovision--success",
              title: "Host successfully unprovisioned",
              variant: "success",
            })
          );
        }
        setModalSpinning(false);
        setIsUnprovisionHostModalOpen(false);
      }
    });
  };

  // [API call] 'Rebuild auto membership'
  const onRebuildAutoMembership = () => {
    // Task can potentially run for a very long time, give feed back that we
    // at least started the task
    dispatch(
      addAlert({
        name: "rebuild-automember-start",
        title:
          "Starting automember rebuild membership task (this may take a long " +
          "time to complete) ...",
        variant: "info",
      })
    );

    executeAutoMemberRebuild([props.host]).then((result) => {
      if ("data" in result) {
        const automemberError = result.data?.error as
          | FetchBaseQueryError
          | SerializedError;

        if (automemberError) {
          // alert: error
          let error: string | undefined = "";
          if ("error" in automemberError) {
            error = automemberError.error;
          } else if ("message" in automemberError) {
            error = automemberError.message;
          }

          dispatch(
            addAlert({
              name: "rebuild-automember-error",
              title: error || "Error when rebuilding membership",
              variant: "danger",
            })
          );
        } else {
          // alert: success
          dispatch(
            addAlert({
              name: "rebuild-automember-success",
              title: "Automember rebuild membership task completed",
              variant: "success",
            })
          );
        }
        // Hide modal
        setIsMembershipModalOpen(!isMembershipModalOpen);
      }
    });
  };

  const membershipModalActions: JSX.Element[] = [
    <Button
      data-cy="modal-button-ok"
      key="rebuild-auto-membership"
      variant="primary"
      type="submit"
      form="rebuild-auto-membership-modal"
    >
      {t("common:actions.ok")}
    </Button>,
    <Button
      data-cy="modal-button-cancel"
      key="cancel-rebuild-auto-membership"
      variant="link"
      onClick={() => setIsMembershipModalOpen(!isMembershipModalOpen)}
    >
      {t("common:actions.cancel")}
    </Button>,
  ];

  const dropdownItems = [
    <DropdownItem
      key="rebuild auto membership"
      data-cy="hosts-tab-settings-kebab-rebuild-auto-membership"
      component="button"
      onClick={() => setIsMembershipModalOpen(!isMembershipModalOpen)}
    >
      {t("host.rebuild")}
    </DropdownItem>,
    <DropdownItem
      key="unprovision"
      data-cy="hosts-tab-settings-kebab-unprovision"
      onClick={() => setIsUnprovisionHostModalOpen(true)}
      component="button"
      isDisabled={!props.host.has_keytab}
    >
      {t("host.unprovision")}
    </DropdownItem>,
    <DropdownItem
      key="set-one-time-password"
      data-cy="hosts-tab-settings-kebab-set-one-time-password"
      onClick={() => setIsPasswordModalOpen(true)}
      component="button"
    >
      {t("host.setOtp")}
    </DropdownItem>,
    <DropdownItem
      key="new certificate"
      component="button"
      data-cy="hosts-tab-settings-kebab-new-certificate"
      onClick={() => setIsCertModalOpen(true)}
    >
      {t("self-service:user.actions.newCertificate")}
    </DropdownItem>,
  ];

  const onKebabToggle = () => {
    setIsKebabOpen(!isKebabOpen);
  };

  const onKebabSelect = (
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    _event: React.MouseEvent<Element, MouseEvent> | undefined
  ) => {
    setIsKebabOpen(!isKebabOpen);
  };

  // 'Save' handler method
  const onSave = () => {
    const modifiedValues = props.modifiedValues();
    modifiedValues.fqdn = props.host.fqdn;
    saveHost(modifiedValues).then((response) => {
      const error =
        "error" in response ? response.error : getRpcError(response.data);
      if (error || !response.data?.result) {
        dispatch(
          addAlert({
            name: "save-error",
            title: describeError(error),
            variant: "danger",
          })
        );
        return;
      }
      dispatch(
        addAlert({
          name: "save-success",
          title: t("host.saved"),
          variant: "success",
        })
      );
      props.onResetValues();
    });
  };

  // 'Revert' handler method
  const onRevert = () => {
    props.onHostChange(props.originalHost);
    dispatch(
      addAlert({
        name: "revert-success",
        title: t("host.reverted"),
        variant: "success",
      })
    );
  };

  // 'Rebuild auto membership' modal fields: Confirmation question
  const confirmationQuestion = [
    {
      id: "question-text",
      pfComponent: <Content component="p">{t("host.rebuildHint")}</Content>,
    },
  ];

  // Toolbar
  const toolbarFields = [
    {
      key: -1,
      element: (
        <span className="ipa-change-state">
          {t(
            props.isModified
              ? "common:workspace.dirty"
              : "common:workspace.saved"
          )}
        </span>
      ),
    },
    {
      key: 0,
      toolbarItemAlignment: { default: "alignEnd" as const },
      element: (
        <Button
          data-cy="hosts-tab-settings-button-refresh"
          variant="plain"
          aria-label={t("common:actions.refresh")}
          title={t("common:actions.refresh")}
          icon={<RedoIcon />}
          onClick={props.onRefresh}
        />
      ),
    },
    {
      key: 1,
      element: (
        <Button
          data-cy="hosts-tab-settings-button-revert"
          variant="secondary"
          isDisabled={!props.isModified}
          onClick={onRevert}
        >
          {t("common:workspace.discard")}
        </Button>
      ),
    },
    {
      key: 2,
      element: (
        <Button
          data-cy="hosts-tab-settings-button-save"
          variant="primary"
          isDisabled={!props.isModified || isSaving}
          onClick={onSave}
          isLoading={isSaving}
          spinnerAriaValueText="Saving"
          spinnerAriaLabel="Saving"
        >
          {t("common:actions.save")}
        </Button>
      ),
    },
    {
      key: 3,
      element: (
        <KebabLayout
          dataCy="hosts-tab-settings-kebab"
          direction={"up"}
          onDropdownSelect={onKebabSelect}
          onKebabToggle={onKebabToggle}
          idKebab="toggle-action-buttons"
          isKebabOpen={isKebabOpen}
          dropdownItems={dropdownItems}
          isDisabled={isSaving}
        />
      ),
    },
  ];

  return (
    <TabLayout id="settings-page" toolbarItems={toolbarFields}>
      <Flex direction={{ default: "column" }} className="ipa-host-sections">
        {props.panel === "settings" && (
          <>
            <TitleLayout
              key={0}
              headingLevel="h2"
              id="host-settings"
              text={t("host.data")}
            />
            <HostSettings
              host={props.host}
              metadata={props.metadata}
              onHostChange={props.onHostChange}
              onRefresh={props.onRefresh}
            />
            <TitleLayout
              key={1}
              headingLevel="h2"
              id="enrollment"
              text={t("host.enrollment")}
            />
            <Enrollment host={props.host} />
          </>
        )}
        {props.panel === "certificates" && (
          <>
            <TitleLayout
              key={2}
              headingLevel="h2"
              id="host-certificate"
              text={t("nav:items.certificates")}
            />
            <HostCertificate
              host={props.host}
              metadata={props.metadata}
              onHostChange={props.onHostChange}
              onRefresh={props.onRefresh}
              certData={props.certData}
            />
          </>
        )}
        {props.panel === "keytab" && (
          <>
            <TitleLayout
              key={3}
              headingLevel="h2"
              id="allow-retrieve-keytab"
              text={t("host.retrieve")}
            />
            <AllowedRetrieveKeytab
              host={props.host}
              onRefresh={props.onRefresh}
            />
            <TitleLayout
              key={4}
              headingLevel="h2"
              id="allow-create-keytab"
              text={t("host.create")}
            />
            <AllowedCreateKeytab
              host={props.host}
              onRefresh={props.onRefresh}
            />
          </>
        )}
      </Flex>
      <ModalErrors errors={modalErrors.getAll()} dataCy="hosts-modal-error" />
      {isMembershipModalOpen && (
        <ModalWithFormLayout
          dataCy="rebuild-auto-membership-modal"
          variantType="medium"
          modalPosition="top"
          offPosition="76px"
          title={t("host.confirm")}
          formId="rebuild-auto-membership-modal"
          fields={confirmationQuestion}
          show={isMembershipModalOpen}
          onClose={() => setIsMembershipModalOpen(!isMembershipModalOpen)}
          onSubmit={onRebuildAutoMembership}
          actions={membershipModalActions}
        />
      )}
      <HostSetPassword
        host={props.host.fqdn || ""}
        isOpen={isPasswordModalOpen}
        onClose={() => setIsPasswordModalOpen(false)}
        onRefresh={props.onRefresh}
      />
      <IssueNewCertificate
        isOpen={isCertModalOpen}
        onClose={onCloseCertModal}
        id={props.host.fqdn}
        showPrincipalFields={false}
        onRefresh={props.onRefresh}
        principal={
          props.host.krbprincipalname ? props.host.krbprincipalname[0] : ""
        }
      />
      <ConfirmationModal
        dataCy="unprovision-host-modal"
        title={t("host.unprovision")}
        isOpen={isUnprovisionHostModalOpen}
        onClose={onCloseUnprovisionHostModal}
        actions={unprovisionHostModalActions}
        messageText={t("host.unprovisionConfirm")}
        messageObj={props.host.fqdn ? props.host.fqdn : ""}
        formId="unprovision-host-form"
        onSubmit={() =>
          onUnprovisionHost(props.host.fqdn ? props.host.fqdn : "")
        }
      />
    </TabLayout>
  );
};

export default HostsSettings;
