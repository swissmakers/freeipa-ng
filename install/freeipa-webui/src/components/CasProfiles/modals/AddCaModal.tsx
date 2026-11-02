import React from "react";
// PatternFly
import {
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
// Router
import { useNavigate } from "react-router";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useCaAddMutation } from "src/services/rpcCasProfiles";
import { getRpcError } from "src/services/rpcErrors";
// Components
import { ErrorAlert, RequestError } from "../PageStates";

type AfterAdd = "close" | "another" | "edit";

// `data.name` of a ValidationError/ConversionError about the subject DN
const SUBJECT_PARAM_NAMES = ["Subject DN", "subject", "ipacasubjectdn"];

interface AddCaModalProps {
  isOpen: boolean;
  onClose: () => void;
}

/** Adder of a (lightweight sub-)CA: legacy ca adder_dialog. */
const AddCaModal = (props: AddCaModalProps) => {
  const { t } = useTranslation("cas-profiles");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [addCa] = useCaAddMutation();

  const [cn, setCn] = React.useState("");
  const [subject, setSubject] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [busy, setBusy] = React.useState<AfterAdd | null>(null);
  const [error, setError] = React.useState<RequestError>(undefined);

  const resetForm = () => {
    setCn("");
    setSubject("");
    setDescription("");
    setError(undefined);
  };

  const onClose = () => {
    resetForm();
    props.onClose();
  };

  const rpcError = getRpcError(error);
  const errorParam = rpcError?.data?.name as string | undefined;
  const subjectError =
    errorParam !== undefined && SUBJECT_PARAM_NAMES.indexOf(errorParam) !== -1;
  const isValid = cn.trim() !== "" && subject.trim() !== "";

  const onAdd = async (after: AfterAdd) => {
    if (!isValid || busy) return;
    setBusy(after);
    setError(undefined);
    const name = cn.trim();
    const result = await addCa({
      cn: name,
      ipacasubjectdn: subject.trim(),
      description: description.trim() || undefined,
    });
    setBusy(null);
    if ("error" in result) {
      setError(result.error);
      return;
    }
    dispatch(
      addAlert({
        name: "add-ca-success",
        title: t("ca.add.success", { name }),
        variant: "success",
      })
    );
    resetForm();
    if (after === "another") return;
    props.onClose();
    if (after === "edit") {
      navigate("/certificate-authorities/" + encodeURIComponent(name));
    }
  };

  const formId = "add-ca-form";

  return (
    <Modal
      variant="medium"
      position="top"
      isOpen={props.isOpen}
      onClose={onClose}
      aria-labelledby="add-ca-modal-title"
      data-cy="add-ca-modal"
    >
      <ModalHeader title={t("ca.add.title")} labelId="add-ca-modal-title" />
      <ModalBody>
        {error !== undefined && (
          <ErrorAlert
            title={t("ca.add.failed")}
            error={error}
            dataCy="add-ca-modal-error"
            className="pf-v6-u-mb-md"
          />
        )}
        <Form
          id={formId}
          onSubmit={(event) => {
            event.preventDefault();
            onAdd("close");
          }}
        >
          <FormGroup label={t("ca.fields.cn")} fieldId="add-ca-cn" isRequired>
            <TextInput
              id="add-ca-cn"
              data-cy="modal-textbox-ca-name"
              value={cn}
              onChange={(_event, value) => setCn(value)}
              isRequired
              autoFocus
            />
            <FormHelperText>
              <HelperText>
                <HelperTextItem>{t("ca.help.cn")}</HelperTextItem>
              </HelperText>
            </FormHelperText>
          </FormGroup>
          <FormGroup
            label={t("ca.fields.ipacasubjectdn")}
            fieldId="add-ca-subject"
            isRequired
          >
            <TextInput
              id="add-ca-subject"
              data-cy="modal-textbox-subject-dn"
              value={subject}
              onChange={(_event, value) => {
                setSubject(value);
                if (subjectError) setError(undefined);
              }}
              validated={subjectError ? "error" : "default"}
              isRequired
            />
            <FormHelperText>
              <HelperText>
                {subjectError ? (
                  <HelperTextItem variant="error">
                    {rpcError?.message}
                  </HelperTextItem>
                ) : (
                  <HelperTextItem>{t("ca.help.subjectDn")}</HelperTextItem>
                )}
              </HelperText>
            </FormHelperText>
          </FormGroup>
          <FormGroup
            label={t("ca.fields.description")}
            fieldId="add-ca-description"
          >
            <TextArea
              id="add-ca-description"
              data-cy="modal-textbox-description"
              value={description}
              onChange={(_event, value) => setDescription(value)}
              resizeOrientation="vertical"
            />
          </FormGroup>
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-add"
          variant="primary"
          type="submit"
          form={formId}
          isDisabled={!isValid || busy !== null}
          isLoading={busy === "close"}
        >
          {busy === "close" ? t("actions.adding") : t("common:actions.add")}
        </Button>
        <Button
          data-cy="modal-button-add-and-add-another"
          variant="secondary"
          onClick={() => onAdd("another")}
          isDisabled={!isValid || busy !== null}
          isLoading={busy === "another"}
        >
          {t("actions.addAndAddAnother")}
        </Button>
        <Button
          data-cy="modal-button-add-and-edit"
          variant="secondary"
          onClick={() => onAdd("edit")}
          isDisabled={!isValid || busy !== null}
          isLoading={busy === "edit"}
        >
          {t("actions.addAndEdit")}
        </Button>
        <Button data-cy="modal-button-cancel" variant="link" onClick={onClose}>
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default AddCaModal;
