import React from "react";
// PatternFly
import {
  Alert,
  Button,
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
  ModalBody,
  ModalFooter,
  ModalHeader,
  TextInput,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// Router
import { Link } from "react-router";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useCertStatusMutation } from "src/services/rpcCertificates";
import { describeError } from "src/services/rpcErrors";
// Utils
import { certificateUrl } from "src/utils/certificateUtils";
import { TOPLEVEL_CA, useCaList } from "../useCertificateOptions";

interface RequestStatusModalProps {
  isOpen: boolean;
  onClose: () => void;
}

/**
 * Status of a certificate signing request (cert_status; part of the legacy
 * cert entity's methods, without a dialog there). Mounted when opened.
 */
const RequestStatusModal = (props: RequestStatusModalProps) => {
  const { t } = useTranslation("certificates");
  const { names: caNames } = useCaList();
  const [requestId, setRequestId] = React.useState("");
  const [cacn, setCacn] = React.useState(TOPLEVEL_CA);
  const [submitted, setSubmitted] = React.useState(false);
  const [checkStatus, { data, isLoading, error, reset }] =
    useCertStatusMutation();

  const requestIdValid = requestId.trim() !== "";

  const onSubmit = (event?: React.FormEvent) => {
    event?.preventDefault();
    setSubmitted(true);
    if (!requestIdValid) return;
    checkStatus({ requestId: requestId.trim(), cacn });
  };

  const onClose = () => {
    reset();
    props.onClose();
  };

  return (
    <Modal
      variant="small"
      isOpen={props.isOpen}
      onClose={onClose}
      aria-labelledby="request-status-modal-title"
      data-cy="certificate-request-status-modal"
    >
      <ModalHeader
        title={t("requestStatus.title")}
        labelId="request-status-modal-title"
      />
      <ModalBody>
        {error && (
          <Alert
            isInline
            variant="danger"
            title={t("requestStatus.error")}
            className="pf-v6-u-mb-md"
            data-cy="certificate-request-status-modal-error"
          >
            {describeError(error)}
          </Alert>
        )}
        <Form id="request-status-form" onSubmit={onSubmit}>
          <FormGroup
            label={t("requestStatus.requestId")}
            fieldId="request-status-id"
            isRequired
          >
            <TextInput
              id="request-status-id"
              data-cy="modal-textbox-request-id"
              value={requestId}
              onChange={(_event, value) => setRequestId(value)}
              validated={submitted && !requestIdValid ? "error" : "default"}
              isRequired
            />
            <FormHelperText>
              <HelperText>
                <HelperTextItem
                  variant={submitted && !requestIdValid ? "error" : "default"}
                >
                  {submitted && !requestIdValid
                    ? t("requestStatus.requestIdRequired")
                    : t("requestStatus.requestIdHelp")}
                </HelperTextItem>
              </HelperText>
            </FormHelperText>
          </FormGroup>
          <FormGroup label={t("requestStatus.ca")} fieldId="request-status-ca">
            <FormSelect
              id="request-status-ca"
              data-cy="modal-select-ca"
              value={cacn}
              onChange={(_event, value) => setCacn(value)}
            >
              {caNames.map((name) => (
                <FormSelectOption key={name} value={name} label={name} />
              ))}
            </FormSelect>
          </FormGroup>
        </Form>
        {data && (
          <DescriptionList
            isHorizontal
            className="pf-v6-u-mt-lg"
            data-cy="certificate-request-status-result"
          >
            <DescriptionListGroup>
              <DescriptionListTerm>
                {t("requestStatus.status")}
              </DescriptionListTerm>
              <DescriptionListDescription>
                {data.requestStatus ?? ""}
              </DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>
                {t("requestStatus.serialNumber")}
              </DescriptionListTerm>
              <DescriptionListDescription>
                {data.serialNumber ? (
                  <Link
                    to={certificateUrl(data.serialNumber, cacn)}
                    onClick={props.onClose}
                  >
                    {data.serialNumber}
                  </Link>
                ) : (
                  <Content component="small">
                    {t("requestStatus.noCertificate")}
                  </Content>
                )}
              </DescriptionListDescription>
            </DescriptionListGroup>
          </DescriptionList>
        )}
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-check"
          variant="primary"
          type="submit"
          form="request-status-form"
          isLoading={isLoading}
          isDisabled={isLoading}
        >
          {t("requestStatus.submit")}
        </Button>
        <Button data-cy="modal-button-close" variant="link" onClick={onClose}>
          {t("common:actions.close")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default RequestStatusModal;
