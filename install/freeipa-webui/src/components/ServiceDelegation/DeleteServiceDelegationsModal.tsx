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
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { useServiceDelegationDeleteMutation } from "src/services/rpcServiceDelegation";
import { describeError } from "src/services/rpcErrors";
// Utils
import { ServiceDelegationKind } from "src/utils/miscConfigUtils";

interface DeleteServiceDelegationsModalProps {
  kind: ServiceDelegationKind;
  names: string[];
  isOpen: boolean;
  onClose: () => void;
  /** Called with the names that were deleted. */
  onDeleted: (names: string[]) => void;
}

/** Confirm and delete service delegation rules or targets (batch). */
const DeleteServiceDelegationsModal = (
  props: DeleteServiceDelegationsModalProps
) => {
  const { t } = useTranslation("misc-config");
  const dispatch = useAppDispatch();
  const [deleteEntries, deleteState] = useServiceDelegationDeleteMutation();
  const k = (key: "deleteTitle" | "deleteMessage" | "deleted") =>
    `serviceDelegation.${props.kind}.${key}` as const;

  const onDelete = () => {
    deleteEntries({ kind: props.kind, cns: props.names })
      .unwrap()
      .then((outcome) => {
        if (outcome.deleted.length > 0) {
          dispatch(
            addAlert({
              name: "delete-service-delegation-success",
              title: t(k("deleted"), { count: outcome.deleted.length }),
              variant: "success",
            })
          );
        }
        outcome.errors.forEach(({ name, error }) =>
          dispatch(
            addAlert({
              name: "delete-service-delegation-error-" + name,
              title: error.message,
              variant: "danger",
            })
          )
        );
        props.onDeleted(outcome.deleted);
        props.onClose();
      })
      .catch((error) =>
        dispatch(
          addAlert({
            name: "delete-service-delegation-error",
            title: describeError(error),
            variant: "danger",
          })
        )
      );
  };

  return (
    <Modal
      variant="small"
      isOpen={props.isOpen}
      onClose={props.onClose}
      data-cy="delete-service-delegation-modal"
      aria-labelledby="delete-service-delegation-modal-title"
    >
      <ModalHeader
        title={t(k("deleteTitle"))}
        titleIconVariant="warning"
        labelId="delete-service-delegation-modal-title"
      />
      <ModalBody>
        <Content component="p">{t(k("deleteMessage"))}</Content>
        <List data-cy="delete-service-delegation-modal-list">
          {props.names.map((name) => (
            <ListItem key={name}>{name}</ListItem>
          ))}
        </List>
      </ModalBody>
      <ModalFooter>
        <Button
          variant="danger"
          data-cy="modal-button-delete"
          isLoading={deleteState.isLoading}
          isDisabled={deleteState.isLoading || props.names.length === 0}
          onClick={onDelete}
        >
          {t("common:actions.delete")}
        </Button>
        <Button
          variant="link"
          data-cy="modal-button-cancel"
          onClick={props.onClose}
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default DeleteServiceDelegationsModal;
