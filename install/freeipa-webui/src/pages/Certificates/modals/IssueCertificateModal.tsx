import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Checkbox,
  Content,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Form,
  FormGroup,
  FormHelperText,
  FormSelect,
  FormSelectOption,
  HelperText,
  HelperTextItem,
  List,
  ListComponent,
  ListItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
  OrderType,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// Router
import { useNavigate } from "react-router";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  CertRequestResult,
  useCertRequestMutation,
} from "src/services/rpcCertificates";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  certificateUrl,
  isValidCsrInput,
  normalizeCsr,
} from "src/utils/certificateUtils";
import {
  TOPLEVEL_CA,
  useCaList,
  useProfileList,
} from "../useCertificateOptions";

interface IssueCertificateModalProps {
  isOpen: boolean;
  onClose: () => void;
}

/**
 * Issue a certificate for any principal (legacy generic request_dialog of the
 * certificate search: principal, add, CA, profile and CSR; cert_request).
 * Mounted when opened. After success it shows the request result.
 */
const IssueCertificateModal = (props: IssueCertificateModalProps) => {
  const { t } = useTranslation("certificates");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const realm = useAppSelector((state) => state.global.environment.realm) as
    | string
    | undefined;
  const subjectBase = useAppSelector(
    (state) => state.global.ipaServerConfiguration.ipacertificatesubjectbase
  ) as string | string[] | undefined;
  const { names: caNames } = useCaList();
  const { profiles } = useProfileList();

  const [principal, setPrincipal] = React.useState("");
  const [add, setAdd] = React.useState(false);
  const [cacn, setCacn] = React.useState(TOPLEVEL_CA);
  const [profileId, setProfileId] = React.useState("");
  const [csr, setCsr] = React.useState("");
  const [submitted, setSubmitted] = React.useState(false);
  const [result, setResult] = React.useState<CertRequestResult>();
  const [request, { isLoading, error, reset }] = useCertRequestMutation();

  const principalValid = principal.trim() !== "";
  const csrValid = isValidCsrInput(csr);
  const base =
    (Array.isArray(subjectBase) ? subjectBase[0] : subjectBase) ||
    (realm ? `O=${realm}` : "O=<realm>");
  const subjectExample = `CN=<${t("issue.commonName")}>,${base}`;

  const onSubmit = async (event?: React.FormEvent) => {
    event?.preventDefault();
    setSubmitted(true);
    if (!principalValid || !csrValid) return;
    const response = await request({
      csr: normalizeCsr(csr),
      principal: principal.trim(),
      add,
      cacn,
      profileId,
    });
    if ("data" in response && response.data) {
      setResult(response.data);
      dispatch(
        addAlert({
          name: "certificate-requested",
          title: t("issue.success"),
          variant: "success",
        })
      );
    }
  };

  const onClose = () => {
    reset();
    props.onClose();
  };

  const onIssueAnother = () => {
    reset();
    setResult(undefined);
    setSubmitted(false);
    setCsr("");
  };

  const onView = () => {
    if (!result?.serialNumber) return;
    props.onClose();
    navigate(certificateUrl(result.serialNumber, result.cacn ?? cacn));
  };

  const resultBody = result && (
    <>
      <Content component="p">
        {result.serialNumber
          ? t("issue.resultIntro")
          : t("issue.resultPending")}
      </Content>
      <DescriptionList isHorizontal data-cy="issue-certificate-modal-result">
        {result.requestId && (
          <DescriptionListGroup>
            <DescriptionListTerm>
              {t("requestStatus.requestId")}
            </DescriptionListTerm>
            <DescriptionListDescription data-cy="issue-certificate-result-request-id">
              {result.requestId}
            </DescriptionListDescription>
          </DescriptionListGroup>
        )}
        {result.requestStatus && (
          <DescriptionListGroup>
            <DescriptionListTerm>
              {t("requestStatus.status")}
            </DescriptionListTerm>
            <DescriptionListDescription>
              {result.requestStatus}
            </DescriptionListDescription>
          </DescriptionListGroup>
        )}
        {result.serialNumber && (
          <DescriptionListGroup>
            <DescriptionListTerm>
              {t("details.serialNumber")}
            </DescriptionListTerm>
            <DescriptionListDescription data-cy="issue-certificate-result-serial">
              {result.serialNumber}
            </DescriptionListDescription>
          </DescriptionListGroup>
        )}
        {result.subject && (
          <DescriptionListGroup>
            <DescriptionListTerm>{t("details.subject")}</DescriptionListTerm>
            <DescriptionListDescription>
              {result.subject}
            </DescriptionListDescription>
          </DescriptionListGroup>
        )}
        <DescriptionListGroup>
          <DescriptionListTerm>{t("details.issuingCa")}</DescriptionListTerm>
          <DescriptionListDescription>
            {result.cacn ?? cacn}
          </DescriptionListDescription>
        </DescriptionListGroup>
      </DescriptionList>
    </>
  );

  const formBody = (
    <>
      {error && (
        <Alert
          isInline
          variant="danger"
          title={t("issue.error")}
          className="pf-v6-u-mb-md"
          data-cy="issue-certificate-modal-error"
        >
          {describeError(error)}
        </Alert>
      )}
      <Form id="issue-certificate-form" onSubmit={onSubmit}>
        <FormGroup
          label={t("issue.principal")}
          fieldId="issue-principal"
          isRequired
        >
          <TextInput
            id="issue-principal"
            data-cy="modal-textbox-principal"
            value={principal}
            onChange={(_event, value) => setPrincipal(value)}
            validated={submitted && !principalValid ? "error" : "default"}
            isRequired
          />
          <FormHelperText>
            <HelperText>
              <HelperTextItem
                variant={submitted && !principalValid ? "error" : "default"}
              >
                {submitted && !principalValid
                  ? t("issue.principalRequired")
                  : t("issue.principalHelp")}
              </HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>
        <FormGroup fieldId="issue-add-principal">
          <Checkbox
            id="issue-add-principal"
            data-cy="modal-checkbox-add-principal"
            label={t("issue.addPrincipal")}
            description={t("issue.addPrincipalHelp")}
            isChecked={add}
            onChange={(_event, checked) => setAdd(checked)}
          />
        </FormGroup>
        <FormGroup label={t("issue.ca")} fieldId="issue-ca" isRequired>
          <FormSelect
            id="issue-ca"
            data-cy="modal-select-ca"
            value={cacn}
            onChange={(_event, value) => setCacn(value)}
          >
            {caNames.map((name) => (
              <FormSelectOption key={name} value={name} label={name} />
            ))}
          </FormSelect>
        </FormGroup>
        <FormGroup label={t("issue.profile")} fieldId="issue-profile">
          <FormSelect
            id="issue-profile"
            data-cy="modal-select-profile"
            value={profileId}
            onChange={(_event, value) => setProfileId(value)}
          >
            <FormSelectOption value="" label={t("issue.defaultProfile")} />
            {profiles.map((profile) => (
              <FormSelectOption
                key={profile.cn}
                value={profile.cn}
                label={
                  profile.description
                    ? `${profile.cn} (${profile.description})`
                    : profile.cn
                }
              />
            ))}
          </FormSelect>
        </FormGroup>
        <List
          component={ListComponent.ol}
          type={OrderType.number}
          data-cy="issue-certificate-modal-instructions"
        >
          <ListItem>
            {t("issue.stepDatabase")}
            <br />
            <code>{`# certutil -N -d <${t("issue.databasePath")}>`}</code>
          </ListItem>
          <ListItem>
            {t("issue.stepCsr", { subject: subjectExample })}
            <br />
            <code>
              {`# certutil -R -d <${t("issue.databasePath")}> -a -g <${t(
                "issue.keySize"
              )}> -s '${subjectExample}'`}
            </code>
          </ListItem>
          <ListItem>
            {t("issue.stepPaste", {
              begin: "-----BEGIN NEW CERTIFICATE REQUEST-----",
              end: "-----END NEW CERTIFICATE REQUEST-----",
            })}
          </ListItem>
        </List>
        <FormGroup label={t("issue.csr")} fieldId="issue-csr" isRequired>
          <TextArea
            id="issue-csr"
            data-cy="modal-textbox-csr"
            value={csr}
            onChange={(_event, value) => setCsr(value)}
            placeholder={t("issue.csrPlaceholder")}
            validated={
              (submitted || csr !== "") && !csrValid ? "error" : "default"
            }
            resizeOrientation="vertical"
            rows={8}
            isRequired
            className="pf-v6-u-font-family-monospace"
          />
          {(submitted || csr !== "") && !csrValid && (
            <FormHelperText>
              <HelperText>
                <HelperTextItem variant="error">
                  {csr.trim() === ""
                    ? t("issue.csrRequired")
                    : t("issue.csrInvalid")}
                </HelperTextItem>
              </HelperText>
            </FormHelperText>
          )}
        </FormGroup>
      </Form>
    </>
  );

  return (
    <Modal
      variant="medium"
      position="top"
      isOpen={props.isOpen}
      onClose={onClose}
      aria-labelledby="issue-certificate-modal-title"
      data-cy="issue-certificate-modal"
    >
      <ModalHeader
        title={result ? t("issue.resultTitle") : t("issue.title")}
        labelId="issue-certificate-modal-title"
      />
      <ModalBody>{result ? resultBody : formBody}</ModalBody>
      <ModalFooter>
        {result ? (
          <>
            {result.serialNumber && (
              <Button
                data-cy="modal-button-view-certificate"
                variant="primary"
                onClick={onView}
              >
                {t("issue.viewCertificate")}
              </Button>
            )}
            <Button
              data-cy="modal-button-issue-another"
              variant="secondary"
              onClick={onIssueAnother}
            >
              {t("issue.issueAnother")}
            </Button>
            <Button
              data-cy="modal-button-close"
              variant="link"
              onClick={onClose}
            >
              {t("common:actions.close")}
            </Button>
          </>
        ) : (
          <>
            <Button
              data-cy="modal-button-issue"
              variant="primary"
              type="submit"
              form="issue-certificate-form"
              isLoading={isLoading}
              isDisabled={isLoading}
            >
              {t("issue.submit")}
            </Button>
            <Button
              data-cy="modal-button-cancel"
              variant="link"
              onClick={onClose}
            >
              {t("common:actions.cancel")}
            </Button>
          </>
        )}
      </ModalFooter>
    </Modal>
  );
};

export default IssueCertificateModal;
