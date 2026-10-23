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
import AddAutomountMapModal from "src/pages/AutomountLocations/AddAutomountMapModal";
// Hooks
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  useAutomountMapDeleteMutation,
  useAutomountMapFindQuery,
} from "src/services/rpcAutomount";
import { describeError } from "src/services/rpcErrors";
// Utils
import { AutomountMap, mapUrl, sortByName } from "src/utils/automountUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToAutomountMapsList {
  location: string;
}

/** Maps of a location (legacy nested search facet "maps"). */
const AutomountMapsList = (props: PropsToAutomountMapsList) => {
  const { t } = useTranslation("automount-selinux");
  const dispatch = useAppDispatch();
  const { searchValue } = useListPageSearchParams();

  const mapsQuery = useAutomountMapFindQuery({
    location: props.location,
    criteria: searchValue,
  });
  const [deleteMaps, deleteState] = useAutomountMapDeleteMutation();

  const [selection, setSelected] = React.useState<string[]>([]);
  const [showAdd, setShowAdd] = React.useState(false);
  const [showDelete, setShowDelete] = React.useState(false);

  const maps = React.useMemo(
    () => sortByName(mapsQuery.data?.entries ?? [], (m) => m.automountmapname),
    [mapsQuery.data]
  );

  // Selections of maps that still exist
  const mapNames = maps.map((m) => m.automountmapname);
  const selected = selection.filter((name) => mapNames.includes(name));

  const columns: EntryColumn<AutomountMap>[] = [
    {
      key: "automountmapname",
      label: t("automount.maps.columns.automountmapname"),
      render: (map) => (
        <Link to={mapUrl(props.location, map.automountmapname)}>
          {map.automountmapname}
        </Link>
      ),
    },
    {
      key: "description",
      label: t("common:labels.description"),
      render: (map) => map.description,
    },
  ];

  const onDelete = () => {
    const names = [...selected];
    deleteMaps({ location: props.location, maps: names }).then((response) => {
      if ("error" in response) {
        dispatch(
          addAlert({
            name: "remove-automount-maps-error",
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
            name: "remove-automount-maps-success",
            title: t("automount.maps.delete.success", {
              count: outcome.succeeded.length,
            }),
            variant: "success",
          })
        );
      }
      if (outcome.failed.length > 0) {
        dispatch(
          addAlert({
            name: "remove-automount-maps-error",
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
        dataCy="automount-maps"
        searchAriaLabel={t("automount.maps.searchLabel")}
        searchPlaceholder={t("automount.maps.searchLabel")}
        tableId="automount-maps-table"
        tableAriaLabel={t("automount.maps.tableLabel", {
          location: props.location,
        })}
        emptyText={t("automount.maps.empty")}
        entries={maps}
        rowId={(map) => map.automountmapname}
        columns={columns}
        isFetching={mapsQuery.isFetching}
        error={mapsQuery.error}
        errorTitle={t("automount.maps.loadError")}
        selected={selected}
        onSelectedChange={setSelected}
        canAdd
        canDelete
        onRefresh={mapsQuery.refetch}
        onAdd={() => setShowAdd(true)}
        onDelete={() => setShowDelete(true)}
      />
      <AddAutomountMapModal
        location={props.location}
        isOpen={showAdd}
        onClose={() => setShowAdd(false)}
      />
      <ConfirmModal
        dataCy="automount-maps-delete-modal"
        title={t("automount.maps.delete.title")}
        message={t("automount.maps.delete.message")}
        items={selected}
        confirmLabel={t("common:actions.delete")}
        isOpen={showDelete}
        isSpinning={deleteState.isLoading}
        onConfirm={onDelete}
        onClose={() => setShowDelete(false)}
      />
    </>
  );
};

export default AutomountMapsList;
