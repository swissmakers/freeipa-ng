import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Content,
  ModalBody,
  ModalFooter,
  ModalHeader,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// i18n
import { useTranslation } from "src/i18n";
// Components
import { describeVaultError } from "src/components/Vaults/vaultErrors";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { useVaultContainerDeleteMutation } from "src/services/rpcVaults";
// Utils
import { VaultContainer } from "src/utils/vaultUtils";

interface PropsToDeleteVaultContainerModal {
  isOpen: boolean;
  onClose: () => void;
  container: VaultContainer;
  /** Human readable name of the container. */
  label: string;
  onDeleted: () => void;
}

/** vaultcontainer_del (the server refuses containers that hold vaults). */
const DeleteVaultContainerModal = (props: PropsToDeleteVaultContainerModal) => {
  const { t } = useTranslation("vaults");
  const dispatch = useAppDispatch();
  const [deleteContainer] = useVaultContainerDeleteMutation();
  const [error, setError] = React.useState("");
  const [isDeleting, setIsDeleting] = React.useState(false);

  const close = () => {
    setError("");
    props.onClose();
  };

  const onDelete = () => {
    setIsDeleting(true);
    setError("");
    deleteContainer(props.container)
      .unwrap()
      .then(() => {
        dispatch(
          addAlert({
            name: "delete-vault-container-success",
            title: t("container.deleted", { name: props.label }),
            variant: "success",
          })
        );
        close();
        props.onDeleted();
      })
      .catch((e) => setError(describeVaultError(e)))
      .finally(() => setIsDeleting(false));
  };

  return (
    <Modal
      data-cy="delete-vault-container-modal"
      variant="small"
      isOpen={props.isOpen}
      onClose={close}
      aria-labelledby="delete-vault-container-modal-title"
    >
      <ModalHeader
        title={t("container.deleteTitle")}
        labelId="delete-vault-container-modal-title"
        titleIconVariant="warning"
      />
      <ModalBody>
        {error && (
          <Alert
            variant="danger"
            isInline
            title={error}
            className="pf-v6-u-mb-md"
            data-cy="delete-vault-container-error"
          />
        )}
        <Content component="p">
          {t("container.deleteQuestion", { name: props.label })}
        </Content>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-delete"
          variant="danger"
          onClick={onDelete}
          isDisabled={isDeleting}
          isLoading={isDeleting}
        >
          {t("common:actions.delete")}
        </Button>
        <Button data-cy="modal-button-cancel" variant="link" onClick={close}>
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default DeleteVaultContainerModal;
