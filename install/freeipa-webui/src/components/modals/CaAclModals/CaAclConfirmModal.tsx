import React from "react";
// PatternFly
import {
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

interface CaAclConfirmModalProps {
  dataCy: string;
  show: boolean;
  title: string;
  question: string;
  /** Entries the action applies to (listed below the question). */
  names?: string[];
  confirmLabel: string;
  workingLabel: string;
  /** data-cy of the confirm button, e.g. "modal-button-delete". */
  confirmDataCy: string;
  isDanger?: boolean;
  isWorking: boolean;
  onConfirm: () => void;
  onClose: () => void;
}

/** Confirmation dialog of the CA ACL pages (delete, enable, remove, ...). */
const CaAclConfirmModal = (props: CaAclConfirmModalProps) => {
  const { t } = useTranslation("caacl");
  const titleId = props.dataCy + "-title";
  const bodyId = props.dataCy + "-body";

  return (
    <Modal
      data-cy={props.dataCy}
      variant="small"
      position="top"
      isOpen={props.show}
      onClose={props.onClose}
      aria-labelledby={titleId}
      aria-describedby={bodyId}
    >
      <ModalHeader title={props.title} labelId={titleId} />
      <ModalBody id={bodyId}>
        <Content component="p">{props.question}</Content>
        {props.names && props.names.length > 0 && (
          <List
            isPlain
            isBordered
            className="pf-v6-u-mt-md"
            aria-label={props.title}
            data-cy={props.dataCy + "-entries"}
          >
            {[...props.names].sort().map((name) => (
              <ListItem key={name}>{name}</ListItem>
            ))}
          </List>
        )}
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy={props.confirmDataCy}
          variant={props.isDanger ? "danger" : "primary"}
          onClick={props.onConfirm}
          isDisabled={props.isWorking}
          isLoading={props.isWorking}
          spinnerAriaValueText={props.workingLabel}
        >
          {props.isWorking ? props.workingLabel : props.confirmLabel}
        </Button>
        <Button
          data-cy="modal-button-cancel"
          variant="link"
          onClick={props.onClose}
          isDisabled={props.isWorking}
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default CaAclConfirmModal;
