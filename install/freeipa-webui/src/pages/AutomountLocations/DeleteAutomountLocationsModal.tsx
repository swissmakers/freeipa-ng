import React from "react";
// Components
import ConfirmModal from "src/components/AutomountSelinux/ConfirmModal";
import {
  batchOutcome,
  failureText,
} from "src/components/AutomountSelinux/batchOutcome";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { useDeleteAutomountLocationsMutation } from "src/services/rpcAutomountLocations";
import { describeError } from "src/services/rpcErrors";
// Data types
import { AutomountLocation } from "src/utils/datatypes/globalDataTypes";
// i18n
import { useTranslation } from "src/i18n";

interface DeleteAutomountLocationsModalProps {
  isOpen: boolean;
  onClose: () => void;
  elementsToDelete: AutomountLocation[];
  clearSelectedElements: () => void;
  onRefresh: () => void;
  updateIsDeleteButtonDisabled: (value: boolean) => void;
  updateIsDeletion: (value: boolean) => void;
}

/** Legacy deleter of `automountlocation` (one `automountlocation_del` each). */
const DeleteAutomountLocationsModal = (
  props: DeleteAutomountLocationsModalProps
) => {
  const { t } = useTranslation("automount-selinux");
  const dispatch = useAppDispatch();

  const [deleteLocations, { isLoading }] =
    useDeleteAutomountLocationsMutation();

  const names = props.elementsToDelete.map((element) => element.cn);

  const onDelete = () => {
    deleteLocations(names).then((response) => {
      if ("error" in response) {
        dispatch(
          addAlert({
            name: "remove-automount-locations-error",
            title: describeError(response.error),
            variant: "danger",
          })
        );
        return;
      }
      const outcome = batchOutcome(names, response.data);
      if (outcome.succeeded.length > 0) {
        dispatch(
          addAlert({
            name: "remove-automount-locations-success",
            title: t("automount.locations.delete.success", {
              count: outcome.succeeded.length,
            }),
            variant: "success",
          })
        );
      }
      if (outcome.failed.length > 0) {
        dispatch(
          addAlert({
            name: "remove-automount-locations-error",
            title: failureText(outcome),
            variant: "danger",
          })
        );
      }
      props.clearSelectedElements();
      props.updateIsDeleteButtonDisabled(true);
      props.updateIsDeletion(true);
      props.onClose();
      props.onRefresh();
    });
  };

  return (
    <ConfirmModal
      dataCy="automount-locations-delete-modal"
      title={t("automount.locations.delete.title")}
      message={t("automount.locations.delete.message")}
      items={names}
      confirmLabel={t("common:actions.delete")}
      isOpen={props.isOpen}
      isSpinning={isLoading}
      onConfirm={onDelete}
      onClose={props.onClose}
    />
  );
};

export default DeleteAutomountLocationsModal;
