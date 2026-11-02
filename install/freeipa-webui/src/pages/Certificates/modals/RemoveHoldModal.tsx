import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Content,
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
import { useCertRemoveHoldMutation } from "src/services/rpcCertificates";
import { describeError } from "src/services/rpcErrors";

interface RemoveHoldModalProps {
  isOpen: boolean;
  onClose: () => void;
  serialNumber: string;
  cacn?: string;
}

/** Take a certificate off hold (legacy remove_hold_action, cert_remove_hold). */
const RemoveHoldModal = (props: RemoveHoldModalProps) => {
  const { t } = useTranslation("certificates");
  const dispatch = useAppDispatch();
  const [removeHold, { isLoading, error, reset }] = useCertRemoveHoldMutation();

  const onConfirm = async () => {
    const response = await removeHold({
      serialNumber: props.serialNumber,
      cacn: props.cacn,
    });
    if ("data" in response) {
      dispatch(
        addAlert({
          name: "certificate-hold-removed",
          title: t("removeHold.success"),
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
      aria-labelledby="remove-hold-modal-title"
      data-cy="remove-hold-certificate-modal"
    >
      <ModalHeader
        title={t("removeHold.title")}
        labelId="remove-hold-modal-title"
      />
      <ModalBody>
        {error && (
          <Alert
            isInline
            variant="danger"
            title={t("removeHold.error")}
            className="pf-v6-u-mb-md"
            data-cy="remove-hold-certificate-modal-error"
          >
            {describeError(error)}
          </Alert>
        )}
        <Content component="p">{t("removeHold.confirmation")}</Content>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-remove-hold"
          variant="primary"
          onClick={onConfirm}
          isLoading={isLoading}
          isDisabled={isLoading}
        >
          {t("removeHold.submit")}
        </Button>
        <Button data-cy="modal-button-cancel" variant="link" onClick={onClose}>
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default RemoveHoldModal;
