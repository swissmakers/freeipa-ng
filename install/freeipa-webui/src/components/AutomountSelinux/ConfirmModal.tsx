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

interface PropsToConfirmModal {
  dataCy: string;
  title: string;
  message: string;
  /** Objects the action applies to. */
  items?: string[];
  confirmLabel: string;
  isOpen: boolean;
  isSpinning: boolean;
  /** "danger" for destructive actions (default). */
  variant?: "danger" | "primary";
  /** Shown below the message (e.g. per-object errors). */
  children?: React.ReactNode;
  onConfirm: () => void;
  onClose: () => void;
}

/** Confirmation of an action (delete, enable, disable) on some objects. */
const ConfirmModal = (props: PropsToConfirmModal) => {
  const { t } = useTranslation("automount-selinux");
  const titleId = props.dataCy + "-title";

  return (
    <Modal
      data-cy={props.dataCy}
      variant="small"
      position="top"
      positionOffset="76px"
      isOpen={props.isOpen}
      onClose={props.onClose}
      aria-labelledby={titleId}
    >
      <ModalHeader
        title={props.title}
        labelId={titleId}
        titleIconVariant={
          (props.variant ?? "danger") === "danger" ? "warning" : undefined
        }
      />
      <ModalBody>
        <Content component="p">{props.message}</Content>
        {props.items && props.items.length > 0 && (
          <List className="pf-v6-u-mt-sm" data-cy={props.dataCy + "-items"}>
            {props.items.map((item) => (
              <ListItem key={item}>
                <strong>{item}</strong>
              </ListItem>
            ))}
          </List>
        )}
        {props.children}
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-ok"
          variant={props.variant ?? "danger"}
          isLoading={props.isSpinning}
          isDisabled={props.isSpinning}
          onClick={props.onConfirm}
        >
          {props.confirmLabel}
        </Button>
        <Button
          data-cy="modal-button-cancel"
          variant="link"
          onClick={props.onClose}
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default ConfirmModal;
