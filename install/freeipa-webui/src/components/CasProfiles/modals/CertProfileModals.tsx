import React from "react";
// PatternFly
import {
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
import {
  useCertprofileDeleteMutation,
  useCertprofileImportMutation,
} from "src/services/rpcCasProfiles";
import { getRpcError, IpaRpcError } from "src/services/rpcErrors";
// Utils
import { isValidProfileId } from "src/utils/casProfilesUtils";
// Components
import BatchConfirmModal from "./BatchConfirmModal";
import ProfileConfigEditor from "../ProfileConfigEditor";
import { ErrorAlert, RequestError } from "../PageStates";

// `data.name` of the server's ValidationError per form field
const ID_PARAMS = ["cn", "id"];
const CONFIG_PARAMS = ["file"];

const paramOf = (error: IpaRpcError | undefined) =>
  typeof error?.data?.name === "string" ? error.data.name : undefined;

type AfterImport = "close" | "edit";

/**
 * Import a certificate profile (certprofile_import): ID, description,
 * store flag and the raw configuration (file upload or pasted text). The
 * server's validation messages are shown at the matching field.
 */
export const ImportCertProfileModal = (props: {
  isOpen: boolean;
  onClose: () => void;
}) => {
  const { t } = useTranslation("cas-profiles");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [importProfile] = useCertprofileImportMutation();

  const [cn, setCn] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [store, setStore] = React.useState(true);
  const [config, setConfig] = React.useState("");
  const [busy, setBusy] = React.useState<AfterImport | null>(null);
  const [error, setError] = React.useState<RequestError>(undefined);
  // the editor is re-mounted on reset so that it forgets the file name
  const [editorKey, setEditorKey] = React.useState(0);

  const resetForm = () => {
    setCn("");
    setDescription("");
    setStore(true);
    setConfig("");
    setError(undefined);
    setEditorKey((key) => key + 1);
  };

  const onClose = () => {
    resetForm();
    props.onClose();
  };

  const rpcError = getRpcError(error);
  const param = paramOf(rpcError);
  const idServerError =
    param !== undefined && ID_PARAMS.indexOf(param) !== -1
      ? rpcError?.message
      : undefined;
  const configServerError =
    param !== undefined && CONFIG_PARAMS.indexOf(param) !== -1
      ? rpcError?.message
      : undefined;
  // other errors (CA backend, permissions) are shown above the form
  const showGeneralError =
    error !== undefined && !idServerError && !configServerError;

  const idSyntaxError = cn !== "" && !isValidProfileId(cn.trim());
  const isValid =
    cn.trim() !== "" &&
    !idSyntaxError &&
    description.trim() !== "" &&
    config.trim() !== "";

  const onImport = async (after: AfterImport) => {
    if (!isValid || busy) return;
    setBusy(after);
    setError(undefined);
    const name = cn.trim();
    const result = await importProfile({
      cn: name,
      description: description.trim(),
      file: config,
      ipacertprofilestoreissued: store,
    });
    setBusy(null);
    if ("error" in result) {
      setError(result.error);
      return;
    }
    dispatch(
      addAlert({
        name: "import-certificate-profile-success",
        title: t("profile.import.success", { name }),
        variant: "success",
      })
    );
    resetForm();
    props.onClose();
    if (after === "edit") {
      navigate("/certificate-profiles/" + encodeURIComponent(name));
    }
  };

  const formId = "import-certificate-profile-form";

  return (
    <Modal
      variant="large"
      position="top"
      isOpen={props.isOpen}
      onClose={onClose}
      aria-labelledby="import-certificate-profile-modal-title"
      data-cy="import-certificate-profile-modal"
    >
      <ModalHeader
        title={t("profile.import.title")}
        description={t("profile.import.description")}
        labelId="import-certificate-profile-modal-title"
      />
      <ModalBody>
        {showGeneralError && (
          <ErrorAlert
            title={t("profile.import.failed")}
            error={error}
            dataCy="import-certificate-profile-modal-error"
            className="pf-v6-u-mb-md"
          />
        )}
        <Form
          id={formId}
          onSubmit={(event) => {
            event.preventDefault();
            onImport("close");
          }}
        >
          <FormGroup
            label={t("profile.fields.cn")}
            fieldId="import-profile-id"
            isRequired
          >
            <TextInput
              id="import-profile-id"
              data-cy="modal-textbox-profile-id"
              value={cn}
              onChange={(_event, value) => {
                setCn(value);
                if (idServerError) setError(undefined);
              }}
              validated={idSyntaxError || idServerError ? "error" : "default"}
              aria-describedby="import-profile-id-helper"
              isRequired
              autoFocus
            />
            <FormHelperText>
              <HelperText id="import-profile-id-helper">
                {idSyntaxError || idServerError ? (
                  <HelperTextItem
                    variant="error"
                    data-cy="modal-helper-profile-id-error"
                  >
                    {idServerError ?? t("profile.help.idInvalid")}
                  </HelperTextItem>
                ) : (
                  <HelperTextItem>{t("profile.help.id")}</HelperTextItem>
                )}
              </HelperText>
            </FormHelperText>
          </FormGroup>
          <FormGroup
            label={t("profile.fields.description")}
            fieldId="import-profile-description"
            isRequired
          >
            <TextInput
              id="import-profile-description"
              data-cy="modal-textbox-description"
              value={description}
              onChange={(_event, value) => setDescription(value)}
              isRequired
            />
          </FormGroup>
          <FormGroup fieldId="import-profile-store-issued">
            <Checkbox
              id="import-profile-store-issued"
              data-cy="modal-checkbox-store-issued"
              label={t("profile.fields.ipacertprofilestoreissued")}
              description={t("profile.help.storeIssued")}
              isChecked={store}
              onChange={(_event, checked) => setStore(checked)}
            />
          </FormGroup>
          <FormGroup
            label={t("profile.fields.config")}
            fieldId="import-profile-config"
            isRequired
          >
            <ProfileConfigEditor
              key={editorKey}
              id="import-profile-config"
              dataCyPrefix="modal"
              value={config}
              onChange={(text) => {
                setConfig(text);
                if (configServerError) setError(undefined);
              }}
              errorText={configServerError}
              isRequired
              rows={12}
            />
          </FormGroup>
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-import"
          variant="primary"
          type="submit"
          form={formId}
          isDisabled={!isValid || busy !== null}
          isLoading={busy === "close"}
        >
          {busy === "close" ? t("actions.importing") : t("actions.import")}
        </Button>
        <Button
          data-cy="modal-button-import-and-edit"
          variant="secondary"
          onClick={() => onImport("edit")}
          isDisabled={!isValid || busy !== null}
          isLoading={busy === "edit"}
        >
          {t("actions.importAndEdit")}
        </Button>
        <Button data-cy="modal-button-cancel" variant="link" onClick={onClose}>
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

/** Delete certificate profiles (one certprofile_del per profile). */
export const DeleteCertProfilesModal = (props: {
  isOpen: boolean;
  names: string[];
  onClose: () => void;
  onDone: (succeeded: string[]) => void;
}) => {
  const { t } = useTranslation("cas-profiles");
  const [deleteProfiles] = useCertprofileDeleteMutation();

  return (
    <BatchConfirmModal
      dataCy="delete-certificate-profiles-modal"
      title={t("profile.delete.title")}
      question={t("profile.delete.question", { count: props.names.length })}
      names={props.names}
      isOpen={props.isOpen}
      onClose={props.onClose}
      confirmLabel={t("common:actions.delete")}
      busyLabel={t("actions.deleting")}
      confirmDataCy="modal-button-delete"
      confirmVariant="danger"
      run={(names) => deleteProfiles(names)}
      successAlertName="remove-certificate-profiles-success"
      successTitle={(count) => t("profile.delete.success", { count })}
      failureTitle={t("profile.delete.failed")}
      onDone={props.onDone}
    />
  );
};
