import { useTranslation } from "src/i18n";
import React from "react";
// PatternFly
import {
  Button,
  Checkbox,
  List,
  ListComponent,
  ListItem,
  MenuToggle,
  MenuToggleElement,
  OrderType,
  Select,
  SelectOption,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
// Hooks
import { addAlert } from "src/store/Global/alerts-slice";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
// Modals
import ModalWithFormLayout, {
  Field,
} from "src/components/layouts/ModalWithFormLayout";
// RTK
import { ErrorResult } from "src/services/rpc";
import {
  CertRequestPayload,
  useAddCertRequestMutation,
  useGetCertProfileQuery,
  useGetCertificateAuthorityQuery,
} from "src/services/rpcCerts";
// Components
import PopoverWithIconLayout from "src/components/layouts/PopoverWithIconLayout";

interface PropsToIssueNewCertificate {
  isOpen: boolean;
  onClose: () => void;
  id: string | undefined;
  showPrincipalFields: boolean | false;
  onRefresh: () => void;
  principal: string | undefined;
}

const IssueNewCertificate = (props: PropsToIssueNewCertificate) => {
  const { t } = useTranslation();
  const dispatch = useAppDispatch();

  // RPC hooks
  const [addCertRequest] = useAddCertRequestMutation();
  const certAuthQuery = useGetCertificateAuthorityQuery(undefined, {
    skip: !props.isOpen,
  });
  const certProfileQuery = useGetCertProfileQuery(undefined, {
    skip: !props.isOpen,
  });

  const ipaServerConfiguration = useAppSelector(
    (state) => state.global.ipaServerConfiguration
  );
  const ipaCertificateSubjectBase =
    ipaServerConfiguration.ipacertificatesubjectbase as string;

  const certAuthList = certAuthQuery.data ?? [];
  const certProfileList = certProfileQuery.data ?? [];

  // 'Principal' and 'Add principal' fields
  // - These will be inferred depending on where the modal is shown from ('Settings' or 'Certificates' pages)
  const [principal, setPrincipal] = React.useState("");
  const [isAddPrincipalChecked, setIsAddPrincipalChecked] =
    React.useState(false);

  const addPrincipalTooltipMessage = () => (
    <div>
      Automatically add the principal if does not exist (service principals
      only)
    </div>
  );

  // 'CA' field - Selector
  const [caChoice, setSelectedCA] = React.useState("");
  const selectedCA = caChoice || certAuthList[0]?.cn?.[0] || "";
  const validCA =
    !!selectedCA && certAuthList.some((ca) => ca.cn[0] === selectedCA);
  const caLabel = certAuthQuery.isError
    ? t("cas-profiles:ca.list.loadFailed")
    : validCA
      ? selectedCA
      : certAuthQuery.isFetching
        ? t("common:labels.loading")
        : t("cas-profiles:ca.list.empty");
  const [isCAOpen, setIsCAOpen] = React.useState(false);
  const onCASelect = (_event, selection) => {
    if (Array.isArray(selection)) {
      setSelectedCA(selection[0]);
    } else {
      setSelectedCA(selection);
    }

    setIsCAOpen(false);
  };

  const onCAToggle = () => {
    setIsCAOpen(!isCAOpen);
  };

  const toggleCA = (toggleRef: React.Ref<MenuToggleElement>) => (
    <MenuToggle
      data-cy="modal-select-ca-toggle"
      ref={toggleRef}
      onClick={onCAToggle}
      className="pf-v6-u-w-100"
      isExpanded={isCAOpen}
      isDisabled={!certAuthList.length || certAuthQuery.isError}
    >
      {caLabel}
    </MenuToggle>
  );

  // 'Profile ID' field - Selector
  const [selectedProfile, setSelectedProfile] = React.useState("");
  const [isProfileOpen, setIsProfileOpen] = React.useState(false);
  const onProfileSelect = (_event, selection) => {
    if (Array.isArray(selection)) {
      setSelectedProfile(selection[0]);
    } else {
      setSelectedProfile(selection);
    }
    setIsProfileOpen(false);
  };

  const onProfileToggle = () => {
    setIsProfileOpen(!isProfileOpen);
  };

  const toggleProfile = (toggleRef: React.Ref<MenuToggleElement>) => (
    <MenuToggle
      data-cy="modal-select-profile-toggle"
      ref={toggleRef}
      onClick={onProfileToggle}
      className="pf-v6-u-w-100"
      isExpanded={isProfileOpen}
      isDisabled={!certProfileList.length || certProfileQuery.isError}
    >
      {certProfileQuery.isError
        ? t("cas-profiles:profile.list.loadFailed")
        : selectedProfile}
    </MenuToggle>
  );

  // Certificate - Text area
  const [certificate, setCertificate] = React.useState("");

  // Manage 'Principal' and 'Add principal' fields
  const principalField = {
    id: "principal",
    name: "Principal",
    pfComponent: (
      <TextInput
        data-cy="modal-textbox-principal"
        id="principal"
        name="principal"
        type="text"
        value={principal}
        onChange={(_event, value) => setPrincipal(value)}
      />
    ),
  };

  const addPrincipalField = {
    id: "add-principal",
    name: "Add principal",
    labelIcon: <PopoverWithIconLayout message={addPrincipalTooltipMessage} />,
    pfComponent: (
      <Checkbox
        data-cy="modal-checkbox-add-principal"
        label="Add principal"
        id="add-principal"
        name="add-principal"
        isChecked={isAddPrincipalChecked}
        onChange={(_event, checked) => setIsAddPrincipalChecked(checked)}
      />
    ),
  };

  // Add certificate
  const canIssue = validCA && !certAuthQuery.isError && !!certificate.trim();
  const onAddCertificate = () => {
    if (!canIssue) return;
    const payload = {
      csr: certificate,
      cacn: selectedCA,
      // Typed in the dialog when it is not opened from an entry
      principal: props.showPrincipalFields ? principal : props.principal,
      profile_id: selectedProfile,
      add: props.showPrincipalFields && isAddPrincipalChecked,
    } as CertRequestPayload;

    addCertRequest(payload).then((response) => {
      if ("data" in response) {
        if (response.data?.result) {
          // Close modal
          resetFieldsAndClose();
          // Set alert: success
          dispatch(
            addAlert({
              name: "add-certificate-success",
              title: "Added certificate to '" + props.id + "'",
              variant: "success",
            })
          );
        } else if (response.data?.error) {
          // Set alert: error
          const errorMessage = response.data.error as ErrorResult;
          dispatch(
            addAlert({
              name: "add-certificate-error",
              title: errorMessage.message,
              variant: "danger",
            })
          );
        }
        // Refresh data to show new changes in the UI
        props.onRefresh();
      }
    });
  };

  // Fields ('Principal' and 'Add principal' first when they are shown; they
  // used to be added to the list in an effect, after it had been rendered)
  const fields: Field[] = [
    ...(props.showPrincipalFields ? [principalField, addPrincipalField] : []),
    {
      id: "certificate-authority-selector",
      name: "CA",
      fieldRequired: true,
      pfComponent: (
        <Select
          data-cy="modal-ca-select"
          id={"ca-selector"}
          aria-label={"Selector for certificate authority"}
          toggle={toggleCA}
          onSelect={onCASelect}
          selected={selectedCA}
          isOpen={isCAOpen}
        >
          {certAuthList.map((option, index) => {
            return (
              <SelectOption
                data-cy={"modal-ca-select-" + option.cn}
                key={index}
                value={option.cn[0]}
              >
                {option.cn[0]}
              </SelectOption>
            );
          })}
        </Select>
      ),
    },
    {
      id: "profile-selector",
      name: "Profile ID",
      pfComponent: (
        <Select
          data-cy="modal-profile-select"
          id={"profile-selector"}
          aria-label={"Selector for profile ID"}
          toggle={toggleProfile}
          onSelect={onProfileSelect}
          selected={selectedProfile}
          isOpen={isProfileOpen}
        >
          {certProfileList.map((option, index) => {
            return (
              <SelectOption
                data-cy={"modal-profile-select-" + option.cn}
                key={index}
                value={option.cn}
              >
                {option.cn}
              </SelectOption>
            );
          })}
        </Select>
      ),
    },
    {
      id: "how-to-issue-certificate",
      pfComponent: (
        <List
          component={ListComponent.ol}
          type={OrderType.number}
          className="pf-v6-u-font-size-md"
        >
          <ListItem>
            Create a certificate database or use an existing one. To create a
            new database:
            <br />
            <code># certutil -N -d ~/certdb/</code>
          </ListItem>
          <ListItem>
            Create a CSR with subject{" "}
            <i>CN=&lt;common name&gt;,O=&lt;realm&gt;</i>, for example: <br />
            <code>
              # certutil -R -d ~/certdb/ -a -g 4096 -s &apos;CN=
              {props.id},{ipaCertificateSubjectBase}
              &apos;
            </code>
          </ListItem>
          <ListItem>
            Copy and paste the CSR (from &quot;
            <code>
              <b>-----BEGIN NEW CERTIFICATE REQUEST-----</b>
            </code>
            &quot;{" to "}
            &quot;
            <code>
              <b>-----END NEW CERTIFICATE REQUEST-----</b>
            </code>
            &quot;) into the text area below:
          </ListItem>
        </List>
      ),
    },
    {
      id: "certificate-textarea-field",
      pfComponent: (
        <TextArea
          data-cy="modal-textbox-certificate"
          id="certificate-textarea"
          name="csr"
          aria-label="Text area for certificate"
          value={certificate}
          onChange={(_event, value) => setCertificate(value)}
          style={{ height: "250px" }}
          className="pf-u-mb-lg"
          placeholder="Paste certificate request here"
          autoFocus
        />
      ),
      fieldRequired: true,
    },
  ];

  // Reset fields and close modal
  const resetFieldsAndClose = () => {
    // Reset fields
    setPrincipal("");
    setIsAddPrincipalChecked(false);
    setSelectedCA("");
    setSelectedProfile("");
    setCertificate("");
    // Close modal
    props.onClose();
  };

  // Actions
  const actions = [
    <Button
      data-cy="modal-button-issue"
      key={"issue-new-certificate"}
      variant="primary"
      type="submit"
      form="issue-new-certificate-form"
      isDisabled={!canIssue}
    >
      Issue
    </Button>,
    <Button
      data-cy="modal-button-cancel"
      key={"cancel-issue-new-certificate"}
      variant="link"
      onClick={resetFieldsAndClose}
    >
      {t("common:actions.cancel")}
    </Button>,
  ];

  return (
    <>
      <ModalWithFormLayout
        dataCy="issue-new-certificate-modal"
        variantType="medium"
        modalPosition="top"
        title={"Issue new certificate for '" + props.id + "'"}
        formId="issue-new-certificate-form"
        fields={fields}
        show={props.isOpen}
        onSubmit={onAddCertificate}
        onClose={resetFieldsAndClose}
        actions={actions}
      />
    </>
  );
};

export default IssueNewCertificate;
