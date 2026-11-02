import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
  TextInput,
  ValidatedOptions,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { useServiceDelegationAddMutation } from "src/services/rpcServiceDelegation";
import { describeError } from "src/services/rpcErrors";
// Utils
import { ServiceDelegationKind } from "src/utils/miscConfigUtils";

/** `cn` pattern of servicedelegation (ipaserver/plugins/servicedelegation.py). */
const NAME_PATTERN = /^[a-zA-Z0-9_.][a-zA-Z0-9_ .-]*[a-zA-Z0-9_.-]?$/;

interface AddServiceDelegationModalProps {
  kind: ServiceDelegationKind;
  isOpen: boolean;
  onClose: () => void;
  /** Called with the name after "Add and edit". */
  onAddAndEdit: (cn: string) => void;
}

const AddServiceDelegationModal = (props: AddServiceDelegationModalProps) => {
  const { t } = useTranslation("misc-config");
  const dispatch = useAppDispatch();
  const [name, setName] = React.useState("");
  const [error, setError] = React.useState<string | null>(null);
  const [addEntry, addState] = useServiceDelegationAddMutation();
  const k = (key: "addTitle" | "added") =>
    `serviceDelegation.${props.kind}.${key}` as const;

  const trimmed = name.trim();
  const isInvalid = trimmed !== "" && !NAME_PATTERN.test(trimmed);

  const close = () => {
    setName("");
    setError(null);
    props.onClose();
  };

  const add = (next: "close" | "another" | "edit") => {
    if (trimmed === "" || isInvalid) return;
    setError(null);
    addEntry({ kind: props.kind, cn: trimmed })
      .unwrap()
      .then((cn) => {
        dispatch(
          addAlert({
            name: "add-service-delegation-success",
            title: t(k("added"), { name: cn || trimmed }),
            variant: "success",
          })
        );
        if (next === "another") {
          setName("");
        } else {
          close();
          if (next === "edit") props.onAddAndEdit(cn || trimmed);
        }
      })
      .catch((err) => setError(describeError(err)));
  };

  const isDisabled = trimmed === "" || isInvalid || addState.isLoading;

  return (
    <Modal
      variant="small"
      isOpen={props.isOpen}
      onClose={close}
      data-cy="add-service-delegation-modal"
      aria-labelledby="add-service-delegation-modal-title"
    >
      <ModalHeader
        title={t(k("addTitle"))}
        labelId="add-service-delegation-modal-title"
      />
      <ModalBody>
        {error && (
          <Alert
            isInline
            variant="danger"
            title={error}
            className="pf-v6-u-mb-md"
            data-cy="add-service-delegation-modal-error"
          />
        )}
        <Form
          id="add-service-delegation-form"
          onSubmit={(event) => {
            event.preventDefault();
            add("close");
          }}
        >
          <FormGroup
            label={t("serviceDelegation.name")}
            fieldId="add-service-delegation-cn"
            isRequired
          >
            <TextInput
              id="add-service-delegation-cn"
              data-cy="add-service-delegation-modal-textbox-cn"
              value={name}
              isRequired
              autoFocus
              validated={
                isInvalid ? ValidatedOptions.error : ValidatedOptions.default
              }
              onChange={(_event, value) => setName(value)}
            />
            {isInvalid && (
              <FormHelperText>
                <HelperText>
                  <HelperTextItem variant="error">
                    {t("serviceDelegation.nameInvalid")}
                  </HelperTextItem>
                </HelperText>
              </FormHelperText>
            )}
          </FormGroup>
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          variant="primary"
          type="submit"
          form="add-service-delegation-form"
          data-cy="modal-button-add"
          isDisabled={isDisabled}
          isLoading={addState.isLoading}
        >
          {t("common:actions.add")}
        </Button>
        <Button
          variant="secondary"
          data-cy="modal-button-add-and-add-another"
          isDisabled={isDisabled}
          onClick={() => add("another")}
        >
          {t("serviceDelegation.addAndAddAnother")}
        </Button>
        <Button
          variant="secondary"
          data-cy="modal-button-add-and-edit"
          isDisabled={isDisabled}
          onClick={() => add("edit")}
        >
          {t("serviceDelegation.addAndEdit")}
        </Button>
        <Button variant="link" data-cy="modal-button-cancel" onClick={close}>
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default AddServiceDelegationModal;
