import React from "react";
// React Router
import { Link } from "react-router";
// Components
import NestedList from "src/components/AutomountSelinux/NestedList";
import { EntryColumn } from "src/components/AutomountSelinux/EntryTable";
import ConfirmModal from "src/components/AutomountSelinux/ConfirmModal";
import {
  batchOutcome,
  failureText,
} from "src/components/AutomountSelinux/batchOutcome";
import AddAutomountKeyModal from "src/pages/AutomountLocations/AddAutomountKeyModal";
// Hooks
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  useAutomountKeyDeleteMutation,
  useAutomountKeyFindQuery,
} from "src/services/rpcAutomount";
import { describeError } from "src/services/rpcErrors";
// Utils
import { AutomountKey, keyUrl, sortByName } from "src/utils/automountUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToAutomountKeysList {
  location: string;
  map: string;
}

/**
 * Keys of a map (legacy `key_search_facet`): the key column links to the
 * key details, selection is by key + mount information.
 */
const AutomountKeysList = (props: PropsToAutomountKeysList) => {
  const { t } = useTranslation("automount-selinux");
  const dispatch = useAppDispatch();
  const { searchValue } = useListPageSearchParams();

  const keysQuery = useAutomountKeyFindQuery({
    location: props.location,
    map: props.map,
    criteria: searchValue,
  });
  const [deleteKeys, deleteState] = useAutomountKeyDeleteMutation();

  const [selection, setSelected] = React.useState<string[]>([]);
  const [showAdd, setShowAdd] = React.useState(false);
  const [showDelete, setShowDelete] = React.useState(false);

  const keys = React.useMemo(
    () => sortByName(keysQuery.data?.entries ?? [], (k) => k.description),
    [keysQuery.data]
  );

  // Selections of keys that still exist
  const selectedKeys = keys.filter((k) => selection.includes(k.description));
  const selected = selectedKeys.map((k) => k.description);

  const columns: EntryColumn<AutomountKey>[] = [
    {
      key: "automountkey",
      label: t("automount.keys.columns.automountkey"),
      render: (key) => (
        <Link
          to={keyUrl(
            props.location,
            props.map,
            key.automountkey,
            key.automountinformation
          )}
        >
          {key.automountkey}
        </Link>
      ),
    },
    {
      key: "automountinformation",
      label: t("automount.keys.columns.automountinformation"),
      render: (key) => key.automountinformation,
    },
  ];

  const onDelete = () => {
    const toDelete = [...selectedKeys];
    deleteKeys({
      location: props.location,
      map: props.map,
      keys: toDelete.map((k) => ({
        key: k.automountkey,
        info: k.automountinformation,
      })),
    }).then((response) => {
      if ("error" in response) {
        dispatch(
          addAlert({
            name: "remove-automount-keys-error",
            title: describeError(response.error),
            variant: "danger",
          })
        );
        return;
      }
      const outcome = batchOutcome(
        toDelete.map((k) => k.automountkey),
        response.data
      );
      if (outcome.succeeded.length > 0) {
        dispatch(
          addAlert({
            name: "remove-automount-keys-success",
            title: t("automount.keys.delete.success", {
              count: outcome.succeeded.length,
            }),
            variant: "success",
          })
        );
      }
      if (outcome.failed.length > 0) {
        dispatch(
          addAlert({
            name: "remove-automount-keys-error",
            title: failureText(outcome),
            variant: "danger",
          })
        );
      }
      setSelected([]);
      setShowDelete(false);
    });
  };

  return (
    <>
      <NestedList
        dataCy="automount-keys"
        searchAriaLabel={t("automount.keys.searchLabel")}
        searchPlaceholder={t("automount.keys.searchLabel")}
        tableId="automount-keys-table"
        tableAriaLabel={t("automount.keys.tableLabel", { map: props.map })}
        emptyText={t("automount.keys.empty")}
        entries={keys}
        rowId={(key) => key.description}
        columns={columns}
        isFetching={keysQuery.isFetching}
        error={keysQuery.error}
        errorTitle={t("automount.keys.loadError")}
        selected={selected}
        onSelectedChange={setSelected}
        canAdd
        canDelete
        onRefresh={keysQuery.refetch}
        onAdd={() => setShowAdd(true)}
        onDelete={() => setShowDelete(true)}
      />
      <AddAutomountKeyModal
        location={props.location}
        map={props.map}
        isOpen={showAdd}
        onClose={() => setShowAdd(false)}
      />
      <ConfirmModal
        dataCy="automount-keys-delete-modal"
        title={t("automount.keys.delete.title")}
        message={t("automount.keys.delete.message")}
        items={selectedKeys.map(
          (k) => `${k.automountkey} ${k.automountinformation}`
        )}
        confirmLabel={t("common:actions.delete")}
        isOpen={showDelete}
        isSpinning={deleteState.isLoading}
        onConfirm={onDelete}
        onClose={() => setShowDelete(false)}
      />
    </>
  );
};

export default AutomountKeysList;
