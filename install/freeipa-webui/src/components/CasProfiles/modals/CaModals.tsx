import React from "react";
// PatternFly
import {
  Button,
  Checkbox,
  Form,
  FormGroup,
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
  useCaDeleteMutation,
  useCaModMutation,
  useCaSetEnabledMutation,
} from "src/services/rpcCasProfiles";
// Components
import BatchConfirmModal from "./BatchConfirmModal";
import { ErrorAlert, RequestError } from "../PageStates";

interface CasModalProps {
  isOpen: boolean;
  names: string[];
  onClose: () => void;
  /** CAs that were processed (to update the selection / navigate). */
  onDone: (succeeded: string[]) => void;
}

/**
 * Delete CAs. The server only deletes disabled CAs, so by default each CA
 * is disabled first (ca_disable + ca_del in one batch).
 */
export const DeleteCasModal = (props: CasModalProps) => {
  const { t } = useTranslation("cas-profiles");
  const [deleteCas] = useCaDeleteMutation();
  const [disableFirst, setDisableFirst] = React.useState(true);

  return (
    <BatchConfirmModal
      dataCy="delete-cas-modal"
      title={t("ca.delete.title")}
      question={t("ca.delete.question", { count: props.names.length })}
      names={props.names}
      isOpen={props.isOpen}
      onClose={props.onClose}
      confirmLabel={t("common:actions.delete")}
      busyLabel={t("actions.deleting")}
      confirmDataCy="modal-button-delete"
      confirmVariant="danger"
      extra={
        <Checkbox
          id="delete-cas-disable-first"
          data-cy="modal-checkbox-disable-first"
          label={t("ca.delete.disableFirst")}
          description={t("ca.delete.disableFirstHelp")}
          isChecked={disableFirst}
          onChange={(_event, checked) => setDisableFirst(checked)}
        />
      }
      run={(names) => deleteCas({ names, disableFirst })}
      successAlertName="remove-cas-success"
      successTitle={(count) => t("ca.delete.success", { count })}
      failureTitle={t("ca.delete.failed")}
      onDone={props.onDone}
    />
  );
};

/** Enable or disable CAs (ca_enable / ca_disable). */
export const SetCasEnabledModal = (
  props: CasModalProps & { enable: boolean }
) => {
  const { t } = useTranslation("cas-profiles");
  const [setEnabled] = useCaSetEnabledMutation();
  const op = props.enable ? "enable" : "disable";

  return (
    <BatchConfirmModal
      dataCy={`${op}-cas-modal`}
      title={props.enable ? t("ca.enable.title") : t("ca.disable.title")}
      question={
        props.enable
          ? t("ca.enable.question", { count: props.names.length })
          : t("ca.disable.question", { count: props.names.length })
      }
      names={props.names}
      isOpen={props.isOpen}
      onClose={props.onClose}
      confirmLabel={
        props.enable ? t("common:actions.enable") : t("common:actions.disable")
      }
      busyLabel={props.enable ? t("actions.enabling") : t("actions.disabling")}
      confirmDataCy={`modal-button-${op}`}
      confirmVariant="primary"
      run={(names) => setEnabled({ names, enable: props.enable })}
      successAlertName={`${op}-cas-success`}
      successTitle={(count) =>
        props.enable
          ? t("ca.enable.success", { count })
          : t("ca.disable.success", { count })
      }
      failureTitle={
        props.enable ? t("ca.enable.failed") : t("ca.disable.failed")
      }
      onDone={props.onDone}
    />
  );
};

/**
 * Rename a CA (ca_mod --rename) and open the renamed CA. Render it only
 * while open: `{isOpen && <RenameCaModal ... />}`.
 */
export const RenameCaModal = (props: {
  isOpen: boolean;
  cn: string;
  onClose: () => void;
}) => {
  const { t } = useTranslation("cas-profiles");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [modCa] = useCaModMutation();
  // mounted when opened (see the callers), so it starts with the old name
  const [newName, setNewName] = React.useState(props.cn);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<RequestError>(undefined);

  const target = newName.trim();
  const isValid = target !== "" && target !== props.cn;

  const onRename = async () => {
    if (!isValid || busy) return;
    setBusy(true);
    setError(undefined);
    const result = await modCa({ cn: props.cn, rename: target });
    setBusy(false);
    if ("error" in result) {
      setError(result.error);
      return;
    }
    dispatch(
      addAlert({
        name: "rename-ca-success",
        title: t("ca.rename.success", { name: props.cn, newName: target }),
        variant: "success",
      })
    );
    props.onClose();
    navigate("/certificate-authorities/" + encodeURIComponent(target), {
      replace: true,
    });
  };

  return (
    <Modal
      variant="small"
      position="top"
      isOpen={props.isOpen}
      onClose={props.onClose}
      aria-labelledby="rename-ca-modal-title"
      data-cy="rename-ca-modal"
    >
      <ModalHeader
        title={t("ca.rename.title", { name: props.cn })}
        labelId="rename-ca-modal-title"
      />
      <ModalBody>
        {error !== undefined && (
          <ErrorAlert
            title={t("ca.rename.failed")}
            error={error}
            dataCy="rename-ca-modal-error"
            className="pf-v6-u-mb-md"
          />
        )}
        <Form
          id="rename-ca-form"
          onSubmit={(event) => {
            event.preventDefault();
            onRename();
          }}
        >
          <FormGroup
            label={t("ca.rename.newName")}
            fieldId="rename-ca-new-name"
            isRequired
          >
            <TextInput
              id="rename-ca-new-name"
              data-cy="modal-textbox-new-name"
              value={newName}
              onChange={(_event, value) => setNewName(value)}
              isRequired
              autoFocus
            />
          </FormGroup>
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-rename"
          variant="primary"
          type="submit"
          form="rename-ca-form"
          isDisabled={!isValid || busy}
          isLoading={busy}
        >
          {busy ? t("actions.renaming") : t("actions.rename")}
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
