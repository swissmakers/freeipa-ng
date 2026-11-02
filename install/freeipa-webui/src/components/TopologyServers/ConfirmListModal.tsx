import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Content,
  List,
  ListItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// i18n
import { useTranslation } from "src/i18n";

interface ConfirmListModalProps {
  dataCy: string;
  title: string;
  question: string;
  /** Objects the action applies to. */
  items: string[];
  confirmLabel: string;
  isLoading: boolean;
  /** Errors of the last attempt (one line per failed object). */
  errors: string[];
  errorTitle: string;
  onConfirm: () => void;
  onClose: () => void;
}

/** Confirmation of a destructive action on a list of objects. */
const ConfirmListModal = (props: ConfirmListModalProps) => {
  const { t } = useTranslation("topology-servers");
  return (
    <Modal
      variant="small"
      isOpen
      onClose={props.onClose}
      aria-labelledby={props.dataCy + "-title"}
      data-cy={props.dataCy}
    >
      <ModalHeader
        title={props.title}
        titleIconVariant="warning"
        labelId={props.dataCy + "-title"}
      />
      <ModalBody>
        <Content component="p">{props.question}</Content>
        <List data-cy={props.dataCy + "-items"}>
          {props.items.map((item) => (
            <ListItem key={item}>{item}</ListItem>
          ))}
        </List>
        {props.errors.length > 0 && (
          <Alert
            variant="danger"
            isInline
            title={props.errorTitle}
            data-cy={props.dataCy + "-error"}
            className="pf-v6-u-mt-md"
          >
            {props.errors.map((error) => (
              <p key={error}>{error}</p>
            ))}
          </Alert>
        )}
      </ModalBody>
      <ModalFooter>
        <Button
          variant="danger"
          onClick={props.onConfirm}
          data-cy="modal-button-delete"
          isLoading={props.isLoading}
          isDisabled={props.isLoading || props.items.length === 0}
        >
          {props.confirmLabel}
        </Button>
        <Button
          variant="link"
          onClick={props.onClose}
          data-cy="modal-button-cancel"
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default ConfirmListModal;
