import React from "react";
// PatternFly
import {
  Button,
  Content,
  List,
  ListItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { BatchOutcome } from "src/services/rpcCasProfiles";
// Components
import { BatchFailuresAlert, ErrorAlert, RequestError } from "../PageStates";

interface BatchConfirmModalProps {
  /** Modal data-cy, e.g. "delete-cas-modal". */
  dataCy: string;
  title: string;
  question: string;
  names: string[];
  isOpen: boolean;
  onClose: () => void;
  confirmLabel: string;
  busyLabel: string;
  /** e.g. "modal-button-delete". */
  confirmDataCy: string;
  confirmVariant: "danger" | "primary";
  /** Extra form content (options) below the list. */
  extra?: React.ReactNode;
  run: (
    names: string[]
  ) => Promise<{ data: BatchOutcome } | { error: RequestError }>;
  successAlertName: string;
  successTitle: (count: number) => string;
  failureTitle: string;
  /** Called with the objects that were processed successfully. */
  onDone: (succeeded: string[]) => void;
}

/**
 * Confirmation of an operation on several objects (delete, enable,
 * disable). Objects that failed stay listed with the server's reason.
 */
const BatchConfirmModal = (props: BatchConfirmModalProps) => {
  const { t } = useTranslation("cas-profiles");
  const dispatch = useAppDispatch();
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<RequestError>(undefined);
  const [failed, setFailed] = React.useState<BatchOutcome["failed"]>([]);

  // results of the last run are dropped when the modal closes
  const onClose = () => {
    setError(undefined);
    setFailed([]);
    props.onClose();
  };

  const onConfirm = async () => {
    setBusy(true);
    setError(undefined);
    setFailed([]);
    const result = await props.run(props.names);
    setBusy(false);
    if ("error" in result) {
      setError(result.error);
      return;
    }
    const { succeeded, failed: failures } = result.data;
    if (succeeded.length > 0) {
      dispatch(
        addAlert({
          name: props.successAlertName,
          title: props.successTitle(succeeded.length),
          variant: "success",
        })
      );
    }
    props.onDone(succeeded);
    if (failures.length > 0) {
      setFailed(failures);
    } else {
      onClose();
    }
  };

  return (
    <Modal
      variant="small"
      position="top"
      isOpen={props.isOpen}
      onClose={onClose}
      aria-labelledby={`${props.dataCy}-title`}
      data-cy={props.dataCy}
    >
      <ModalHeader title={props.title} labelId={`${props.dataCy}-title`} />
      <ModalBody>
        {error !== undefined && (
          <ErrorAlert
            title={props.failureTitle}
            error={error}
            dataCy={`${props.dataCy}-error`}
            className="pf-v6-u-mb-md"
          />
        )}
        {failed.length > 0 && (
          <BatchFailuresAlert
            title={props.failureTitle}
            failed={failed}
            dataCy={`${props.dataCy}-error`}
          />
        )}
        <Content component="p" className="pf-v6-u-mt-md">
          {props.question}
        </Content>
        <List aria-label={props.title} data-cy={`${props.dataCy}-list`}>
          {props.names.map((name) => (
            <ListItem key={name}>{name}</ListItem>
          ))}
        </List>
        {props.extra && <div className="pf-v6-u-mt-md">{props.extra}</div>}
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy={props.confirmDataCy}
          variant={props.confirmVariant}
          onClick={onConfirm}
          isDisabled={busy || props.names.length === 0}
          isLoading={busy}
        >
          {busy ? props.busyLabel : props.confirmLabel}
        </Button>
        <Button data-cy="modal-button-cancel" variant="link" onClick={onClose}>
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default BatchConfirmModal;
