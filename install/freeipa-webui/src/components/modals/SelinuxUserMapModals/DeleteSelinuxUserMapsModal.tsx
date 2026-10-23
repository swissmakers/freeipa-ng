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
import { useDeleteSelinuxUserMapsMutation } from "src/services/rpcSelinuxUserMaps";
import { describeError } from "src/services/rpcErrors";
// Data types
import { SELinuxUserMap } from "src/utils/datatypes/globalDataTypes";
// i18n
import { useTranslation } from "src/i18n";

interface DeleteSelinuxUserMapsModalProps {
  isOpen: boolean;
  onClose: () => void;
  elementsToDelete: SELinuxUserMap[];
  clearSelectedElements: () => void;
  onRefresh: () => void;
  updateIsDeleteButtonDisabled: (value: boolean) => void;
  updateIsDeletion: (value: boolean) => void;
}

/** Legacy deleter of `selinuxusermap` (one `selinuxusermap_del` each). */
const DeleteSelinuxUserMapsModal = (props: DeleteSelinuxUserMapsModalProps) => {
  const { t } = useTranslation("automount-selinux");
  const dispatch = useAppDispatch();

  const [deleteSelinuxUserMaps, { isLoading }] =
    useDeleteSelinuxUserMapsMutation();

  const names = props.elementsToDelete.map((element) => element.cn);

  const onDelete = () => {
    deleteSelinuxUserMaps(names).then((response) => {
      if ("error" in response) {
        dispatch(
          addAlert({
            name: "remove-selinux-user-maps-error",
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
            name: "remove-selinux-user-maps-success",
            title: t("selinux.delete.success", {
              count: outcome.succeeded.length,
            }),
            variant: "success",
          })
        );
      }
      if (outcome.failed.length > 0) {
        dispatch(
          addAlert({
            name: "remove-selinux-user-maps-error",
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
      dataCy="selinux-user-maps-delete-modal"
      title={t("selinux.delete.title")}
      message={t("selinux.delete.message")}
      items={names}
      confirmLabel={t("common:actions.delete")}
      isOpen={props.isOpen}
      isSpinning={isLoading}
      onConfirm={onDelete}
      onClose={props.onClose}
    />
  );
};

export default DeleteSelinuxUserMapsModal;
