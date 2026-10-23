import React from "react";
// Components
import CaAclConfirmModal from "./CaAclConfirmModal";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  useCaaclDeleteMutation,
  useCaaclSetEnabledMutation,
} from "src/services/rpcCaAcls";
// Utils
import {
  alertBatchErrors,
  alertError,
  batchSuccessCount,
} from "src/utils/caAclFeedback";
// i18n
import { useTranslation } from "src/i18n";

export type CaAclAction = "delete" | "enable" | "disable";

interface PropsToActionModal {
  action: CaAclAction;
  show: boolean;
  /** CA ACLs the action applies to. */
  cns: string[];
  /**
   * Details page: one CA ACL, question with its name ("Are you sure you
   * want to delete "x"?") instead of "the selected entries".
   */
  single?: boolean;
  onClose: () => void;
  /** Called after the operation with the entries that succeeded. */
  onDone: (succeeded: number) => void;
}

const DATA_CY: Record<CaAclAction, string> = {
  delete: "delete-caacls-modal",
  enable: "enable-caacls-modal",
  disable: "disable-caacls-modal",
};

/** Delete, enable or disable CA ACLs (legacy batch actions / header actions). */
const CaAclActionModal = (props: PropsToActionModal) => {
  const { t } = useTranslation("caacl");
  const dispatch = useAppDispatch();
  const [deleteCaAcls, deleteState] = useCaaclDeleteMutation();
  const [setEnabled, enableState] = useCaaclSetEnabledMutation();
  const isWorking = deleteState.isLoading || enableState.isLoading;
  const name = props.cns[0] ?? "";

  const texts = {
    delete: {
      title: props.single ? t("details.deleteTitle") : t("delete.title"),
      question: props.single
        ? t("details.deleteQuestion", { name })
        : t("delete.question"),
      confirm: t("common:actions.delete"),
      working: t("delete.deleting"),
    },
    enable: {
      title: props.single ? t("details.enableTitle") : t("enable.title"),
      question: props.single
        ? t("details.enableQuestion", { name })
        : t("enable.question"),
      confirm: t("common:actions.enable"),
      working: t("enable.working"),
    },
    disable: {
      title: props.single ? t("details.disableTitle") : t("disable.title"),
      question: props.single
        ? t("details.disableQuestion", { name })
        : t("disable.question"),
      confirm: t("common:actions.disable"),
      working: t("disable.working"),
    },
  }[props.action];

  const successTitle = (count: number) => {
    if (props.single) {
      return t(
        props.action === "delete"
          ? "details.deleted"
          : props.action === "enable"
            ? "details.enabled"
            : "details.disabled",
        { name }
      );
    }
    return t(
      props.action === "delete"
        ? "delete.success"
        : props.action === "enable"
          ? "enable.success"
          : "disable.success",
      { count }
    );
  };

  const onConfirm = async () => {
    const result =
      props.action === "delete"
        ? await deleteCaAcls(props.cns)
        : await setEnabled({
            cns: props.cns,
            enabled: props.action === "enable",
          });

    if ("error" in result && result.error) {
      alertError(dispatch, result.error, `${props.action}-caacls-error`);
      props.onClose();
      return;
    }
    const response = result.data;
    alertBatchErrors(dispatch, response, `${props.action}-caacls-error`);
    const succeeded = batchSuccessCount(response);
    if (succeeded > 0) {
      dispatch(
        addAlert({
          name:
            props.action === "delete"
              ? "remove-caacls-success"
              : `${props.action}-caacls-success`,
          title: successTitle(succeeded),
          variant: "success",
        })
      );
    }
    props.onDone(succeeded);
    props.onClose();
  };

  return (
    <CaAclConfirmModal
      dataCy={DATA_CY[props.action]}
      show={props.show}
      title={texts.title}
      question={texts.question}
      names={props.single ? undefined : props.cns}
      confirmLabel={texts.confirm}
      workingLabel={texts.working}
      confirmDataCy={`modal-button-${props.action}`}
      isDanger={props.action === "delete"}
      isWorking={isWorking}
      onConfirm={onConfirm}
      onClose={props.onClose}
    />
  );
};

export default CaAclActionModal;
