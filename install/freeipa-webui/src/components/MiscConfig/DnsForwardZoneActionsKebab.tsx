import React from "react";
// PatternFly
import { Button, DropdownItem } from "@patternfly/react-core";
// Navigation
import { useNavigate } from "react-router";
// Layouts
import KebabLayout from "src/components/layouts/KebabLayout";
import ConfirmationModal from "src/components/modals/ConfirmationModal";
// i18n
import { KeyOf, useTranslation } from "src/i18n";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  useDnsForwardZoneAddPermissionMutation,
  useDnsForwardZoneDeleteOneMutation,
  useDnsForwardZonePermissionQuery,
  useDnsForwardZoneRemovePermissionMutation,
  useDnsForwardZoneSetActiveMutation,
} from "src/services/rpcMiscConfig";
import { describeError } from "src/services/rpcErrors";

interface DnsForwardZoneActionsKebabProps {
  /** Zone name (`idnsname`). */
  idnsname: string;
  /** data-cy of the kebab; items are `<dataCy>-add-permission` etc. */
  dataCy: string;
  isDisabled?: boolean;
  /** Reload the details after enable / disable. */
  onRefresh?: () => void;
}

type Operation = "enable" | "disable" | "delete" | "add" | "remove";

const TEXTS: Record<
  Operation,
  { title: KeyOf<"misc-config">; confirm: KeyOf<"misc-config"> }
> = {
  enable: {
    title: "dnsForwardZone.enableTitle",
    confirm: "dnsForwardZone.enableConfirm",
  },
  disable: {
    title: "dnsForwardZone.disableTitle",
    confirm: "dnsForwardZone.disableConfirm",
  },
  delete: {
    title: "dnsForwardZone.deleteTitle",
    confirm: "dnsForwardZone.deleteConfirm",
  },
  add: {
    title: "dnsForwardZone.addPermissionTitle",
    confirm: "dnsForwardZone.addPermissionConfirm",
  },
  remove: {
    title: "dnsForwardZone.removePermissionTitle",
    confirm: "dnsForwardZone.removePermissionConfirm",
  },
};

/**
 * Actions of a DNS forward zone details page (legacy dns.js
 * dnsforwardzone details facet): Enable, Disable, Delete, and
 * "Add permission" / "Remove permission" for the system permission
 * "Manage DNS zone <zone>". Enable / disable follow `idnszoneactive`; only
 * the permission action that matches the current state is enabled, and
 * only when `managedby` is writable.
 */
const DnsForwardZoneActionsKebab = (props: DnsForwardZoneActionsKebabProps) => {
  const { t } = useTranslation("misc-config");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [isOpen, setIsOpen] = React.useState(false);
  const [operation, setOperation] = React.useState<Operation | null>(null);

  const status = useDnsForwardZonePermissionQuery(props.idnsname, {
    skip: props.idnsname === "",
  });
  const [addPermission, addState] = useDnsForwardZoneAddPermissionMutation();
  const [removePermission, removeState] =
    useDnsForwardZoneRemovePermissionMutation();
  const [setActive, activeState] = useDnsForwardZoneSetActiveMutation();
  const [deleteZone, deleteState] = useDnsForwardZoneDeleteOneMutation();
  const isBusy =
    addState.isLoading ||
    removeState.isLoading ||
    activeState.isLoading ||
    deleteState.isLoading;

  const current = status.isFetching ? undefined : status.data;
  const canAdd = !!current && current.canManage && !current.hasPermission;
  const canRemove = !!current && current.canManage && current.hasPermission;

  const run = (op: Operation): Promise<string> => {
    switch (op) {
      case "add":
        return addPermission(props.idnsname).unwrap();
      case "remove":
        return removePermission(props.idnsname).unwrap();
      case "enable":
      case "disable":
        return setActive({
          idnsname: props.idnsname,
          active: op === "enable",
        }).unwrap();
      case "delete":
        return deleteZone(props.idnsname).unwrap();
    }
  };

  const onConfirm = () => {
    if (operation === null) return;
    const op = operation;
    const isPermission = op === "add" || op === "remove";
    run(op)
      .then((summary) => {
        dispatch(
          addAlert({
            name: isPermission
              ? "dns-forward-zone-permission-success"
              : "dns-forward-zone-" + op + "-success",
            title: summary,
            variant: "success",
          })
        );
        if (op === "delete") {
          navigate("/dns-forward-zones");
        } else if (!isPermission) {
          props.onRefresh?.();
        }
      })
      .catch((error) =>
        dispatch(
          addAlert({
            name: isPermission
              ? "dns-forward-zone-permission-error"
              : "dns-forward-zone-" + op + "-error",
            title: describeError(error),
            variant: "danger",
          })
        )
      )
      .finally(() => setOperation(null));
  };

  const item = (op: Operation, label: string, isDisabled: boolean) => (
    <DropdownItem
      key={op}
      data-cy={
        props.dataCy +
        (op === "add" || op === "remove" ? `-${op}-permission` : `-${op}`)
      }
      isDisabled={isDisabled}
      onClick={() => setOperation(op)}
    >
      {label}
    </DropdownItem>
  );

  const items = [
    item("enable", t("common:actions.enable"), !current || current.isActive),
    item("disable", t("common:actions.disable"), !current || !current.isActive),
    item("delete", t("common:actions.delete"), false),
    item("add", t("actions.addPermission"), !canAdd),
    item("remove", t("actions.removePermission"), !canRemove),
  ];

  const texts = operation ? TEXTS[operation] : TEXTS.add;
  const isPermissionOperation = operation === "add" || operation === "remove";

  return (
    <>
      <KebabLayout
        dataCy={props.dataCy}
        idKebab="dns-forward-zone-actions"
        direction="up"
        isKebabOpen={isOpen}
        onKebabToggle={() => setIsOpen(!isOpen)}
        onDropdownSelect={() => setIsOpen(false)}
        dropdownItems={items}
        isDisabled={props.isDisabled}
      />
      <ConfirmationModal
        dataCy={
          isPermissionOperation || operation === null
            ? "dns-forward-zone-permission-modal"
            : "dns-forward-zone-" + operation + "-modal"
        }
        title={t(texts.title)}
        isOpen={operation !== null}
        onClose={() => setOperation(null)}
        messageText={t(texts.confirm)}
        messageObj={props.idnsname}
        formId="dns-forward-zone-action-form"
        onSubmit={onConfirm}
        actions={[
          <Button
            key="ok"
            variant={operation === "delete" ? "danger" : "primary"}
            type="submit"
            form="dns-forward-zone-action-form"
            data-cy="modal-button-ok"
            isLoading={isBusy}
            isDisabled={isBusy}
          >
            {operation === "delete"
              ? t("common:actions.delete")
              : t("common:actions.ok")}
          </Button>,
          <Button
            key="cancel"
            variant="link"
            data-cy="modal-button-cancel"
            onClick={() => setOperation(null)}
          >
            {t("common:actions.cancel")}
          </Button>,
        ]}
      />
    </>
  );
};

export default DnsForwardZoneActionsKebab;
