import React from "react";
// PatternFly
import {
  Alert,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  Radio,
  TextArea,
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
import { useAutomountMapAddMutation } from "src/services/rpcAutomount";
import { describeError } from "src/services/rpcErrors";
// Utils
import { AutomountMapType, mapUrl } from "src/utils/automountUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToAddAutomountMapModal {
  location: string;
  isOpen: boolean;
  onClose: () => void;
}

/**
 * Legacy `automountmap_adder_dialog`: a direct map (`automountmap_add`) or
 * an indirect map with its mount point in a parent map
 * (`automountmap_add_indirect`).
 */
const AddAutomountMapModal = (props: PropsToAddAutomountMapModal) => {
  const { t } = useTranslation("automount-selinux");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [addMap, { isLoading }] = useAutomountMapAddMutation();

  const [type, setType] = React.useState<AutomountMapType>("direct");
  const [name, setName] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [key, setKey] = React.useState("");
  const [parentmap, setParentmap] = React.useState("");
  const [error, setError] = React.useState("");

  const reset = () => {
    setType("direct");
    setName("");
    setDescription("");
    setKey("");
    setParentmap("");
    setError("");
  };

  const onClose = () => {
    reset();
    props.onClose();
  };

  const isIndirect = type === "indirect";
  const isSubmitDisabled =
    name.trim() === "" || (isIndirect && key.trim() === "");

  const onSubmit = (mode: AddMode) => {
    const mapName = name.trim();
    setError("");
    addMap({
      location: props.location,
      map: mapName,
      type,
      description,
      key: isIndirect ? key.trim() : undefined,
      parentmap: isIndirect ? parentmap.trim() : undefined,
    }).then((response) => {
      if ("error" in response) {
        setError(describeError(response.error));
        return;
      }
      dispatch(
        addAlert({
          name: "add-automount-map-success",
          title: t("automount.maps.add.success", { name: mapName }),
          variant: "success",
        })
      );
      reset();
      if (mode === "another") return;
      props.onClose();
      if (mode === "edit") navigate(mapUrl(props.location, mapName));
    });
  };

  return (
    <FormModal
      dataCy="add-automount-map-modal"
      formId="add-automount-map-modal-form"
      title={t("automount.maps.add.title")}
      isOpen={props.isOpen}
      isSubmitDisabled={isSubmitDisabled}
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
            data-cy="add-automount-map-error"
            className="pf-v6-u-mb-md"
          />
        ) : undefined
      }
    >
      <FormGroup
        role="radiogroup"
        isInline
        fieldId="modal-form-automount-map-type"
        label={t("automount.maps.add.mapType")}
      >
        <Radio
          id="modal-form-automount-map-type-direct"
          data-cy="modal-radio-direct"
          name="automount-map-type"
          label={t("automount.maps.add.direct")}
          isChecked={type === "direct"}
          onChange={() => setType("direct")}
        />
        <Radio
          id="modal-form-automount-map-type-indirect"
          data-cy="modal-radio-indirect"
          name="automount-map-type"
          label={t("automount.maps.add.indirect")}
          isChecked={type === "indirect"}
          onChange={() => setType("indirect")}
        />
      </FormGroup>
      <FormGroup
        label={t("automount.maps.columns.automountmapname")}
        fieldId="modal-form-automount-map-name"
        isRequired
      >
        <TextInput
          data-cy="modal-textbox-automountmapname"
          id="modal-form-automount-map-name"
          name="automountmapname"
          value={name}
          onChange={(_event, value) => setName(value)}
          isRequired
        />
      </FormGroup>
      <FormGroup
        label={t("common:labels.description")}
        fieldId="modal-form-automount-map-description"
      >
        <TextArea
          data-cy="modal-textarea-description"
          id="modal-form-automount-map-description"
          name="description"
          value={description}
          onChange={(_event, value) => setDescription(value)}
          resizeOrientation="vertical"
        />
      </FormGroup>
      {isIndirect && (
        <>
          <FormGroup
            label={t("automount.maps.add.key")}
            fieldId="modal-form-automount-map-key"
            isRequired
          >
            <TextInput
              data-cy="modal-textbox-key"
              id="modal-form-automount-map-key"
              name="key"
              value={key}
              onChange={(_event, value) => setKey(value)}
              isRequired
            />
            <FormHelperText>
              <HelperText>
                <HelperTextItem>
                  {t("automount.maps.add.keyHelp")}
                </HelperTextItem>
              </HelperText>
            </FormHelperText>
          </FormGroup>
          <FormGroup
            label={t("automount.maps.add.parentmap")}
            fieldId="modal-form-automount-map-parentmap"
          >
            <TextInput
              data-cy="modal-textbox-parentmap"
              id="modal-form-automount-map-parentmap"
              name="parentmap"
              value={parentmap}
              placeholder="auto.master"
              onChange={(_event, value) => setParentmap(value)}
            />
            <FormHelperText>
              <HelperText>
                <HelperTextItem>
                  {t("automount.maps.add.parentmapHelp")}
                </HelperTextItem>
              </HelperText>
            </FormHelperText>
          </FormGroup>
        </>
      )}
    </FormModal>
  );
};

export default AddAutomountMapModal;
