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
  TextArea,
  TextInput,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// React Router
import { useNavigate } from "react-router";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useLocationAddMutation } from "src/services/rpcTopologyServers";
import { describeError } from "src/services/rpcErrors";

interface AddLocationModalProps {
  onClose: () => void;
}

// Relative DNS name (the server checks the details, IDN names are allowed):
// no white space, no leading/trailing or double dots
const isLocationName = (value: string) =>
  !/\s/.test(value) && !/^\.|\.$|\.\./.test(value);

/**
 * Add an IPA location (legacy location adder: name and description), with
 * "Add", "Add and add another" and "Add and edit". Mount it only while open.
 */
const AddLocationModal = (props: AddLocationModalProps) => {
  const { t } = useTranslation("topology-servers");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [addLocation, { isLoading }] = useLocationAddMutation();

  const [name, setName] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [error, setError] = React.useState<string | undefined>();

  const trimmed = name.trim();
  const nameValid = trimmed === "" || isLocationName(trimmed);

  const add = (then: "close" | "another" | "edit") => {
    if (trimmed === "" || !nameValid) return;
    setError(undefined);
    addLocation({ idnsname: trimmed, description }).then((response) => {
      if ("error" in response) {
        setError(describeError(response.error));
        return;
      }
      dispatch(
        addAlert({
          name: "add-location-success",
          title: t("locations.added", { name: trimmed }),
          variant: "success",
        })
      );
      if (then === "another") {
        setName("");
        setDescription("");
      } else {
        props.onClose();
        if (then === "edit") {
          navigate("/locations/" + encodeURIComponent(trimmed));
        }
      }
    });
  };

  return (
    <Modal
      variant="small"
      isOpen
      onClose={props.onClose}
      aria-labelledby="add-location-modal-title"
      data-cy="add-location-modal"
    >
      <ModalHeader
        title={t("locations.addTitle")}
        labelId="add-location-modal-title"
      />
      <ModalBody>
        <Form
          id="add-location-form"
          onSubmit={(event) => {
            event.preventDefault();
            add("close");
          }}
        >
          <FormGroup
            label={t("locations.fields.name")}
            fieldId="add-location-name"
            isRequired
          >
            <TextInput
              id="add-location-name"
              data-cy="modal-textbox-location-name"
              value={name}
              onChange={(_e, value) => setName(value)}
              validated={nameValid ? "default" : "error"}
              isRequired
            />
            <FormHelperText>
              <HelperText>
                <HelperTextItem variant={nameValid ? "default" : "error"}>
                  {nameValid
                    ? t("locations.nameHelp")
                    : t("locations.nameInvalid")}
                </HelperTextItem>
              </HelperText>
            </FormHelperText>
          </FormGroup>
          <FormGroup
            label={t("locations.fields.description")}
            fieldId="add-location-description"
          >
            <TextArea
              id="add-location-description"
              data-cy="modal-textbox-description"
              value={description}
              onChange={(_e, value) => setDescription(value)}
              autoResize
            />
          </FormGroup>
          {error && (
            <Alert
              variant="danger"
              isInline
              title={t("locations.addFailed")}
              data-cy="add-location-modal-error"
            >
              {error}
            </Alert>
          )}
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          variant="primary"
          type="submit"
          form="add-location-form"
          data-cy="modal-button-add"
          isLoading={isLoading}
          isDisabled={trimmed === "" || !nameValid || isLoading}
        >
          {t("common:actions.add")}
        </Button>
        <Button
          variant="secondary"
          data-cy="modal-button-add-and-add-another"
          onClick={() => add("another")}
          isDisabled={trimmed === "" || !nameValid || isLoading}
        >
          {t("locations.addAndAddAnother")}
        </Button>
        <Button
          variant="secondary"
          data-cy="modal-button-add-and-edit"
          onClick={() => add("edit")}
          isDisabled={trimmed === "" || !nameValid || isLoading}
        >
          {t("locations.addAndEdit")}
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

export default AddLocationModal;
