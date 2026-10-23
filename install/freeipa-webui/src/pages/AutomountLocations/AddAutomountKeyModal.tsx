import React from "react";
// PatternFly
import {
  Alert,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  TextInput,
} from "@patternfly/react-core";
// React Router
import { useNavigate } from "react-router";
// Components
import FormModal, { AddMode } from "src/components/AutomountSelinux/FormModal";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { useAutomountKeyAddMutation } from "src/services/rpcAutomount";
import { describeError } from "src/services/rpcErrors";
// Utils
import { firstString, keyUrl } from "src/utils/automountUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToAddAutomountKeyModal {
  location: string;
  map: string;
  isOpen: boolean;
  onClose: () => void;
}

/** Legacy adder of `automountkey` (key, mount information). */
const AddAutomountKeyModal = (props: PropsToAddAutomountKeyModal) => {
  const { t } = useTranslation("automount-selinux");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [addKey, { isLoading }] = useAutomountKeyAddMutation();

  const [key, setKey] = React.useState("");
  const [info, setInfo] = React.useState("");
  const [error, setError] = React.useState("");

  const reset = () => {
    setKey("");
    setInfo("");
    setError("");
  };

  const onClose = () => {
    reset();
    props.onClose();
  };

  const onSubmit = (mode: AddMode) => {
    const newKey = key.trim();
    const newInfo = info.trim();
    setError("");
    addKey({
      location: props.location,
      map: props.map,
      key: newKey,
      info: newInfo,
    }).then((response) => {
      if ("error" in response) {
        setError(describeError(response.error));
        return;
      }
      dispatch(
        addAlert({
          name: "add-automount-key-success",
          title: t("automount.keys.add.success", { name: newKey }),
          variant: "success",
        })
      );
      reset();
      if (mode === "another") return;
      props.onClose();
      if (mode === "edit") {
        // legacy show_edit_page: open the key with the stored values
        const entry = (response.data?.result?.result ?? {}) as Record<
          string,
          unknown
        >;
        navigate(
          keyUrl(
            props.location,
            props.map,
            firstString(entry.automountkey) || newKey,
            firstString(entry.automountinformation) || newInfo
          )
        );
      }
    });
  };

  return (
    <FormModal
      dataCy="add-automount-key-modal"
      formId="add-automount-key-modal-form"
      title={t("automount.keys.add.title")}
      isOpen={props.isOpen}
      isSubmitDisabled={key.trim() === "" || info.trim() === ""}
      isSpinning={isLoading}
      onSubmit={onSubmit}
      onClose={onClose}
      withAddAnother
      withAddAndEdit
      variant="medium"
      alert={
        error ? (
          <Alert
            isInline
            variant="danger"
            title={error}
            data-cy="add-automount-key-error"
            className="pf-v6-u-mb-md"
          />
        ) : undefined
      }
    >
      <FormGroup
        label={t("automount.keys.columns.automountkey")}
        fieldId="modal-form-automount-key"
        isRequired
      >
        <TextInput
          data-cy="modal-textbox-automountkey"
          id="modal-form-automount-key"
          name="automountkey"
          value={key}
          onChange={(_event, value) => setKey(value)}
          isRequired
        />
      </FormGroup>
      <FormGroup
        label={t("automount.keys.columns.automountinformation")}
        fieldId="modal-form-automount-information"
        isRequired
      >
        <TextInput
          data-cy="modal-textbox-automountinformation"
          id="modal-form-automount-information"
          name="automountinformation"
          value={info}
          onChange={(_event, value) => setInfo(value)}
          isRequired
        />
        <FormHelperText>
          <HelperText>
            <HelperTextItem>{t("automount.keys.add.infoHelp")}</HelperTextItem>
          </HelperText>
        </FormHelperText>
      </FormGroup>
    </FormModal>
  );
};

export default AddAutomountKeyModal;
