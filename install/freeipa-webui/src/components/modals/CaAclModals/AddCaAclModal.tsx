import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Checkbox,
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
// RPC
import { useCaaclAddMutation } from "src/services/rpcCaAcls";
import { describeError } from "src/services/rpcErrors";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToAddModal {
  show: boolean;
  onClose: () => void;
}

type AddMode = "add" | "another" | "edit";

/**
 * Adder of CA ACLs (legacy adder_dialog: name, CA category "all",
 * description; buttons Add, Add and add another, Add and edit).
 */
const AddCaAclModal = (props: PropsToAddModal) => {
  const { t } = useTranslation("caacl");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [addCaAcl, { isLoading }] = useCaaclAddMutation();

  const [cn, setCn] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [allCas, setAllCas] = React.useState(false);
  const [nameTouched, setNameTouched] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [mode, setMode] = React.useState<AddMode>("add");
  const nameRef = React.useRef<HTMLInputElement>(null);

  const reset = () => {
    setCn("");
    setDescription("");
    setAllCas(false);
    setNameTouched(false);
    setError(null);
  };

  const onClose = () => {
    reset();
    props.onClose();
  };

  const nameIsValid = cn.trim() !== "";

  const onAdd = async (addMode: AddMode) => {
    setMode(addMode);
    setNameTouched(true);
    if (!nameIsValid) return;
    setError(null);
    const name = cn.trim();
    const result = await addCaAcl({
      cn: name,
      description: description.trim() || undefined,
      ipacacategory: allCas ? "all" : undefined,
    });
    if ("error" in result && result.error) {
      setError(describeError(result.error));
      return;
    }
    dispatch(
      addAlert({
        name: "add-caacl-success",
        title: t("add.success", { name }),
        variant: "success",
      })
    );
    if (addMode === "another") {
      reset();
      nameRef.current?.focus();
      return;
    }
    onClose();
    if (addMode === "edit") {
      navigate("/ca-acls/" + encodeURIComponent(name));
    }
  };

  const isWorking = (m: AddMode) => isLoading && mode === m;

  return (
    <Modal
      data-cy="add-caacl-modal"
      variant="small"
      position="top"
      isOpen={props.show}
      onClose={onClose}
      aria-labelledby="add-caacl-modal-title"
    >
      <ModalHeader title={t("add.title")} labelId="add-caacl-modal-title" />
      <ModalBody>
        {error && (
          <Alert
            data-cy="add-caacl-modal-error"
            variant="danger"
            isInline
            title={error}
            className="pf-v6-u-mb-md"
          />
        )}
        <Form
          id="add-caacl-modal-form"
          onSubmit={(event) => {
            event.preventDefault();
            onAdd("add");
          }}
        >
          <FormGroup label={t("fields.cn")} fieldId="caacl-add-cn" isRequired>
            <TextInput
              data-cy="modal-textbox-cn"
              id="caacl-add-cn"
              name="cn"
              ref={nameRef}
              value={cn}
              onChange={(_event, value) => setCn(value)}
              onBlur={() => setNameTouched(true)}
              isRequired
              validated={nameTouched && !nameIsValid ? "error" : "default"}
              autoFocus
            />
            {nameTouched && !nameIsValid && (
              <FormHelperText>
                <HelperText>
                  <HelperTextItem variant="error">
                    {t("add.nameRequired")}
                  </HelperTextItem>
                </HelperText>
              </FormHelperText>
            )}
          </FormGroup>
          <FormGroup
            label={t("fields.ipacacategory")}
            fieldId="caacl-add-ipacacategory"
            role="group"
          >
            <Checkbox
              data-cy="modal-checkbox-ipacacategory"
              id="caacl-add-ipacacategory"
              name="ipacacategory"
              label={t("add.all")}
              isChecked={allCas}
              onChange={(_event, checked) => setAllCas(checked)}
              description={t("categories.noCaNote")}
            />
          </FormGroup>
          <FormGroup
            label={t("fields.description")}
            fieldId="caacl-add-description"
          >
            <TextArea
              data-cy="modal-textbox-description"
              id="caacl-add-description"
              name="description"
              value={description}
              onChange={(_event, value) => setDescription(value)}
              autoResize
            />
          </FormGroup>
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-add"
          type="submit"
          form="add-caacl-modal-form"
          isDisabled={isLoading}
          isLoading={isWorking("add")}
          spinnerAriaValueText={t("add.adding")}
        >
          {t("common:actions.add")}
        </Button>
        <Button
          data-cy="modal-button-add-and-add-another"
          variant="secondary"
          onClick={() => onAdd("another")}
          isDisabled={isLoading}
          isLoading={isWorking("another")}
          spinnerAriaValueText={t("add.adding")}
        >
          {t("add.addAndAddAnother")}
        </Button>
        <Button
          data-cy="modal-button-add-and-edit"
          variant="secondary"
          onClick={() => onAdd("edit")}
          isDisabled={isLoading}
          isLoading={isWorking("edit")}
          spinnerAriaValueText={t("add.adding")}
        >
          {t("add.addAndEdit")}
        </Button>
        <Button
          data-cy="modal-button-cancel"
          variant="link"
          onClick={onClose}
          isDisabled={isLoading}
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default AddCaAclModal;
