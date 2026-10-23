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
import {
  useDisableSelinuxUserMapsMutation,
  useEnableSelinuxUserMapsMutation,
} from "src/services/rpcSelinuxUserMaps";
import { describeError } from "src/services/rpcErrors";
// Data types
import { SELinuxUserMap } from "src/utils/datatypes/globalDataTypes";
// i18n
import { useTranslation } from "src/i18n";

interface EnableDisableSelinuxUserMapsModalProps {
  isOpen: boolean;
  onClose: () => void;
  elementsList: string[];
  setElementsList: (elementsList: SELinuxUserMap[]) => void;
  operation: "enable" | "disable";
  onRefresh: () => void;
}

/** Legacy `batch_enable` / `batch_disable` actions of the search page. */
const EnableDisableSelinuxUserMapsModal = (
  props: EnableDisableSelinuxUserMapsModalProps
) => {
  const { t } = useTranslation("automount-selinux");
  const dispatch = useAppDispatch();

  const [disableMaps, disableState] = useDisableSelinuxUserMapsMutation();
  const [enableMaps, enableState] = useEnableSelinuxUserMapsMutation();

  const onEnableDisable = () => {
    const names = [...props.elementsList];
    const operation = props.operation === "enable" ? enableMaps : disableMaps;

    operation(names).then((response) => {
      if ("error" in response) {
        dispatch(
          addAlert({
            name: "selinux-user-maps-status-error",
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
            name: "selinux-user-maps-status-success",
            title: t(`selinux.${props.operation}.success`, {
              count: outcome.succeeded.length,
            }),
            variant: "success",
          })
        );
      }
      if (outcome.failed.length > 0) {
        dispatch(
          addAlert({
            name: "selinux-user-maps-status-error",
            title: failureText(outcome),
            variant: "danger",
          })
        );
      }
      props.setElementsList([]);
      props.onRefresh();
      props.onClose();
    });
  };

  return (
    <ConfirmModal
      dataCy="selinux-user-maps-enable-disable-modal"
      title={t(`selinux.${props.operation}.title`)}
      message={t(`selinux.${props.operation}.message`)}
      items={props.elementsList}
      confirmLabel={t(`common:actions.${props.operation}`)}
      variant="primary"
      isOpen={props.isOpen}
      isSpinning={enableState.isLoading || disableState.isLoading}
      onConfirm={onEnableDisable}
      onClose={props.onClose}
    />
  );
};

export default EnableDisableSelinuxUserMapsModal;
