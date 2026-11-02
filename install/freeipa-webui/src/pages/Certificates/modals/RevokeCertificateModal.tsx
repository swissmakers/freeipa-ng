import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Content,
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
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { useCertRevokeMutation } from "src/services/rpcCertificates";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  CERTIFICATE_HOLD,
  REVOCATION_REASONS,
} from "src/utils/certificateUtils";
import { TOPLEVEL_CA, useCaList } from "../useCertificateOptions";

interface RevokeCertificateModalProps {
  isOpen: boolean;
  onClose: () => void;
  serialNumber: string;
  /** CA that issued the certificate (preselected, legacy facet.state.cacn). */
  cacn?: string;
}

/**
 * Revoke a certificate with a CRL reason (legacy IPA.cert.revoke_dialog:
 * reason select and CA select). Mounted when opened.
 */
const RevokeCertificateModal = (props: RevokeCertificateModalProps) => {
  const { t } = useTranslation("certificates");
  const dispatch = useAppDispatch();
  const { names: caNames } = useCaList();
  const [reason, setReason] = React.useState("0");
  const [cacn, setCacn] = React.useState(props.cacn || TOPLEVEL_CA);
  const [revoke, { isLoading, error, reset }] = useCertRevokeMutation();

  const caOptions = caNames.includes(cacn) ? caNames : [cacn, ...caNames];

  const onSubmit = async (event?: React.FormEvent) => {
    event?.preventDefault();
    const response = await revoke({
      serialNumber: props.serialNumber,
      cacn,
      revocationReason: Number(reason),
    });
    if ("data" in response) {
      dispatch(
        addAlert({
          name: "certificate-revoked",
          title: t("revoke.success"),
          variant: "success",
        })
      );
      props.onClose();
    }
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
      aria-labelledby="revoke-certificate-modal-title"
      data-cy="revoke-certificate-modal"
    >
      <ModalHeader
        title={t("revoke.title")}
        labelId="revoke-certificate-modal-title"
      />
      <ModalBody>
        <Content component="p">{t("revoke.confirmation")}</Content>
        {error && (
          <Alert
            isInline
            variant="danger"
            title={t("revoke.error")}
            className="pf-v6-u-mb-md"
            data-cy="revoke-certificate-modal-error"
          >
            {describeError(error)}
          </Alert>
        )}
        <Form id="revoke-certificate-form" onSubmit={onSubmit}>
          <FormGroup label={t("revoke.reason")} fieldId="revocation-reason">
            <FormSelect
              id="revocation-reason"
              data-cy="modal-select-revocation-reason"
              value={reason}
              onChange={(_event, value) => setReason(value)}
            >
              {REVOCATION_REASONS.map((item) => (
                <FormSelectOption
                  key={item.code}
                  value={String(item.code)}
                  label={t(`reasons.${item.key}`)}
                />
              ))}
            </FormSelect>
            {Number(reason) === CERTIFICATE_HOLD && (
              <FormHelperText>
                <HelperText>
                  <HelperTextItem>{t("revoke.holdNote")}</HelperTextItem>
                </HelperText>
              </FormHelperText>
            )}
          </FormGroup>
          <FormGroup label={t("revoke.ca")} fieldId="revocation-ca">
            <FormSelect
              id="revocation-ca"
              data-cy="modal-select-ca"
              value={cacn}
              onChange={(_event, value) => setCacn(value)}
            >
              {caOptions.map((name) => (
                <FormSelectOption key={name} value={name} label={name} />
              ))}
            </FormSelect>
          </FormGroup>
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-revoke"
          variant="danger"
          type="submit"
          form="revoke-certificate-form"
          isLoading={isLoading}
          isDisabled={isLoading}
        >
          {t("revoke.submit")}
        </Button>
        <Button data-cy="modal-button-cancel" variant="link" onClick={onClose}>
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default RevokeCertificateModal;
