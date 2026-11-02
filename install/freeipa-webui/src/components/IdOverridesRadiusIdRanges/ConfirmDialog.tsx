import React from "react";
// PatternFly
import {
  Button,
  Content,
  ModalBody,
  ModalFooter,
  ModalHeader,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// i18n
import { useTranslation } from "src/i18n";

interface ConfirmDialogProps {
  isOpen: boolean;
  title: string;
  message: string;
  confirmLabel: string;
  onConfirm: () => void;
  onClose: () => void;
  /** Request running: spinner on the confirm button, buttons disabled. */
  isBusy?: boolean;
  variant?: "danger" | "primary";
  dataCy: string;
}

/** Confirmation dialog (delete, remove certificate, ...). */
const ConfirmDialog = (props: ConfirmDialogProps) => {
  const { t } = useTranslation("idoverrides-radius-idranges");
  const titleId = props.dataCy + "-title";
  const bodyId = props.dataCy + "-body";

  return (
    <Modal
      variant="small"
      isOpen={props.isOpen}
      onClose={props.onClose}
      aria-labelledby={titleId}
      aria-describedby={bodyId}
      data-cy={props.dataCy}
    >
      <ModalHeader
        title={props.title}
        labelId={titleId}
        titleIconVariant={props.variant === "primary" ? undefined : "warning"}
      />
      <ModalBody id={bodyId}>
        <Content component="p">{props.message}</Content>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-confirm"
          variant={props.variant ?? "danger"}
          onClick={props.onConfirm}
          isLoading={props.isBusy}
          isDisabled={props.isBusy}
          spinnerAriaValueText={t("shared.working")}
        >
          {props.confirmLabel}
        </Button>
        <Button
          data-cy="modal-button-cancel"
          variant="link"
          onClick={props.onClose}
          isDisabled={props.isBusy}
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default ConfirmDialog;
