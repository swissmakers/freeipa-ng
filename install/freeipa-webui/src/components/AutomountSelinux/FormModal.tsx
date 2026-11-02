import React from "react";
// PatternFly
import {
  Button,
  Form,
  ModalBody,
  ModalFooter,
  ModalHeader,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// i18n
import { useTranslation } from "src/i18n";

/**
 * How an adder was submitted (legacy adder dialog buttons "Add",
 * "Add and Add Another", "Add and Edit").
 */
export type AddMode = "add" | "another" | "edit";

interface PropsToFormModal {
  dataCy: string;
  formId: string;
  title: string;
  isOpen: boolean;
  isSubmitDisabled: boolean;
  isSpinning: boolean;
  onSubmit: (mode: AddMode) => void;
  onClose: () => void;
  /** Offer "Add and add another". */
  withAddAnother?: boolean;
  /** Offer "Add and edit". */
  withAddAndEdit?: boolean;
  /** Label of the main button (default "Add"). */
  submitLabel?: string;
  /** Error shown above the form. */
  alert?: React.ReactNode;
  variant?: "small" | "medium";
  children: React.ReactNode;
}

/**
 * Modal with a form and the adder buttons of the area's pages. Pressing
 * Enter submits with mode "add".
 */
const FormModal = (props: PropsToFormModal) => {
  const { t } = useTranslation("automount-selinux");
  // The clicked button (a ref: the submit event follows the click before
  // React re-renders); the state only drives the spinner
  const modeRef = React.useRef<AddMode>("add");
  const [mode, setMode] = React.useState<AddMode>("add");

  const onSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    const submitMode = modeRef.current;
    modeRef.current = "add";
    if (props.isSubmitDisabled || props.isSpinning) return;
    setMode(submitMode);
    props.onSubmit(submitMode);
  };

  const button = (buttonMode: AddMode, label: string, dataCy: string) => (
    <Button
      key={buttonMode}
      data-cy={dataCy}
      variant={buttonMode === "add" ? "primary" : "secondary"}
      type="submit"
      form={props.formId}
      isDisabled={props.isSubmitDisabled || props.isSpinning}
      isLoading={props.isSpinning && mode === buttonMode}
      onClick={() => {
        modeRef.current = buttonMode;
      }}
    >
      {label}
    </Button>
  );

  const actions = [
    button(
      "add",
      props.submitLabel ?? t("common:actions.add"),
      "modal-button-add"
    ),
  ];
  if (props.withAddAnother) {
    actions.push(
      button(
        "another",
        t("modals.addAndAddAnother"),
        "modal-button-add-another"
      )
    );
  }
  if (props.withAddAndEdit) {
    actions.push(
      button("edit", t("modals.addAndEdit"), "modal-button-add-and-edit")
    );
  }
  actions.push(
    <Button
      key="cancel"
      data-cy="modal-button-cancel"
      variant="link"
      onClick={props.onClose}
    >
      {t("common:actions.cancel")}
    </Button>
  );

  return (
    <Modal
      data-cy={props.dataCy}
      variant={props.variant ?? "small"}
      position="top"
      positionOffset="76px"
      isOpen={props.isOpen}
      onClose={props.onClose}
      aria-labelledby={props.formId + "-title"}
    >
      <ModalHeader title={props.title} labelId={props.formId + "-title"} />
      <ModalBody>
        {props.alert}
        <Form id={props.formId} onSubmit={onSubmit}>
          {props.children}
        </Form>
      </ModalBody>
      <ModalFooter>{actions}</ModalFooter>
    </Modal>
  );
};

export default FormModal;
