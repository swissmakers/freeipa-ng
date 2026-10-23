import React from "react";
// PatternFly
import { Alert, FormGroup, TextInput } from "@patternfly/react-core";
// React Router
import { useNavigate } from "react-router";
// Components
import FormModal, { AddMode } from "src/components/AutomountSelinux/FormModal";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { useAddAutomountLocationMutation } from "src/services/rpcAutomountLocations";
import { describeError } from "src/services/rpcErrors";
// Utils
import { locationUrl } from "src/utils/automountUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToAddAutomountLocationModal {
  isOpen: boolean;
  onClose: () => void;
  onRefresh: () => void;
}

/** Legacy adder of `automountlocation` (field `cn`). */
const AddAutomountLocationModal = (props: PropsToAddAutomountLocationModal) => {
  const { t } = useTranslation("automount-selinux");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();

  const [addLocation, { isLoading }] = useAddAutomountLocationMutation();

  const [locationName, setLocationName] = React.useState<string>("");
  const [error, setError] = React.useState<string>("");

  const cleanAndCloseModal = () => {
    setLocationName("");
    setError("");
    props.onClose();
  };

  const onAddLocation = (mode: AddMode) => {
    const name = locationName.trim();
    setError("");
    addLocation({ locationName: name }).then((response) => {
      if ("error" in response) {
        setError(describeError(response.error));
        return;
      }
      dispatch(
        addAlert({
          name: "add-automount-location-success",
          title: t("automount.locations.add.success", { name }),
          variant: "success",
        })
      );
      setLocationName("");
      props.onRefresh();
      if (mode === "another") return;
      props.onClose();
      if (mode === "edit") navigate(locationUrl(name));
    });
  };

  return (
    <FormModal
      dataCy="add-automount-location-modal"
      formId="add-automount-location-modal-form"
      title={t("automount.locations.add.title")}
      isOpen={props.isOpen}
      isSubmitDisabled={locationName.trim() === ""}
      isSpinning={isLoading}
      onSubmit={onAddLocation}
      onClose={cleanAndCloseModal}
      withAddAnother
      withAddAndEdit
      alert={
        error ? (
          <Alert
            isInline
            variant="danger"
            title={error}
            data-cy="add-automount-location-error"
            className="pf-v6-u-mb-md"
          />
        ) : undefined
      }
    >
      <FormGroup
        label={t("automount.locations.columns.cn")}
        fieldId="modal-form-automount-location-name"
        isRequired
      >
        <TextInput
          data-cy="modal-textbox-automount-location-name"
          id="modal-form-automount-location-name"
          name="cn"
          value={locationName}
          onChange={(_event, value) => setLocationName(value)}
          isRequired
          autoFocus
        />
      </FormGroup>
    </FormModal>
  );
};

export default AddAutomountLocationModal;
