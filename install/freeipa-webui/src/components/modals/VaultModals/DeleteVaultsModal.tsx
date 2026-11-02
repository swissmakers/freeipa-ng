import React from "react";
// PatternFly
import {
  Button,
  Content,
  ModalBody,
  ModalFooter,
  ModalHeader,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { useVaultDeleteMutation, VaultRef } from "src/services/rpcVaults";
import { getBatchRpcErrors } from "src/services/rpcErrors";
// Components
import { describeVaultError } from "src/components/Vaults/vaultErrors";
// Utils
import { containerOwnerName, vaultKey } from "src/utils/vaultUtils";

interface PropsToDeleteVaultsModal {
  isOpen: boolean;
  onClose: () => void;
  vaults: VaultRef[];
  /** Called after the deletion (also partial) with the deleted vaults. */
  onDeleted: (deleted: VaultRef[]) => void;
}

/**
 * Delete vaults (one vault_del per vault with its container option, legacy
 * deleter_dialog with additional_table_attrs username/service/shared).
 */
const DeleteVaultsModal = (props: PropsToDeleteVaultsModal) => {
  const { t } = useTranslation("vaults");
  const dispatch = useAppDispatch();
  const [deleteVaults] = useVaultDeleteMutation();
  const [isDeleting, setIsDeleting] = React.useState(false);

  const showOwner = props.vaults.some((v) => containerOwnerName(v.container));

  const onDelete = () => {
    setIsDeleting(true);
    deleteVaults(props.vaults)
      .unwrap()
      .then((response) => {
        const results = (response.result?.results ?? []) as unknown as {
          error?: unknown;
        }[];
        const deleted = props.vaults.filter(
          (_v, idx) => results[idx] && !results[idx].error
        );
        const errors = getBatchRpcErrors(response);
        if (deleted.length > 0) {
          dispatch(
            addAlert({
              name: "remove-vaults-success",
              title: t("delete.success", { count: deleted.length }),
              variant: "success",
            })
          );
        }
        errors.forEach((error, idx) =>
          dispatch(
            addAlert({
              name: "remove-vaults-error-" + idx,
              title: error.message,
              variant: "danger",
            })
          )
        );
        props.onDeleted(deleted);
        props.onClose();
      })
      .catch((error) => {
        dispatch(
          addAlert({
            name: "remove-vaults-error",
            title: describeVaultError(error),
            variant: "danger",
          })
        );
      })
      .finally(() => setIsDeleting(false));
  };

  return (
    <Modal
      data-cy="delete-vaults-modal"
      variant="medium"
      position="top"
      positionOffset="76px"
      isOpen={props.isOpen}
      onClose={props.onClose}
      aria-labelledby="delete-vaults-modal-title"
    >
      <ModalHeader
        title={t("delete.title")}
        labelId="delete-vaults-modal-title"
        titleIconVariant="warning"
      />
      <ModalBody>
        <Content component="p">
          {t("delete.question", { count: props.vaults.length })}
        </Content>
        <Content component="p">{t("delete.secretWarning")}</Content>
        <Table aria-label={t("delete.tableAria")} variant="compact" borders>
          <Thead>
            <Tr>
              <Th>{t("fields.cn")}</Th>
              {showOwner && <Th>{t("fields.container")}</Th>}
            </Tr>
          </Thead>
          <Tbody>
            {props.vaults.map((v) => (
              <Tr key={vaultKey(v.cn, v.container)}>
                <Td dataLabel={t("fields.cn")}>{v.cn}</Td>
                {showOwner && (
                  <Td dataLabel={t("fields.container")}>
                    {containerOwnerName(v.container)}
                  </Td>
                )}
              </Tr>
            ))}
          </Tbody>
        </Table>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-delete"
          variant="danger"
          onClick={onDelete}
          isDisabled={isDeleting || props.vaults.length === 0}
          isLoading={isDeleting}
        >
          {t("common:actions.delete")}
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

export default DeleteVaultsModal;
