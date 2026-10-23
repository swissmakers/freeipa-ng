import React from "react";
// PatternFly
import {
  Button,
  Flex,
  FlexItem,
  ToolbarItemVariant,
} from "@patternfly/react-core";
// React Router
import { Link } from "react-router";
// Layouts
import PageLayout from "src/components/layouts/PageLayout";
import SearchInputLayout from "src/components/layouts/SearchInputLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
// Components
import TopologyTable from "src/components/TopologyServers/TopologyTable";
import ListPagination from "src/components/TopologyServers/ListPagination";
import { LoadError } from "src/components/TopologyServers/PageStates";
import AddLocationModal from "src/components/TopologyServers/AddLocationModal";
import ConfirmListModal from "src/components/TopologyServers/ConfirmListModal";
import { alertMessages } from "src/components/TopologyServers/messageAlerts";
// Hooks
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import {
  useLocationDeleteMutation,
  useLocationFindQuery,
} from "src/services/rpcTopologyServers";
import { describeError } from "src/services/rpcErrors";
// Utils
import { IpaLocation } from "src/utils/topologyServersUtils";

/**
 * IPA locations (legacy topology.js `location` search facet): search,
 * add, delete.
 */
const Locations = () => {
  const { t } = useTranslation("topology-servers");
  const dispatch = useAppDispatch();
  const { page, perPage, searchValue } = useListPageSearchParams();

  const query = useLocationFindQuery({ criteria: searchValue, sizeLimit: 0 });
  const [deleteLocations, { isLoading: isDeleting }] =
    useLocationDeleteMutation();

  const locations = query.data?.locations ?? [];
  const shown = locations.slice((page - 1) * perPage, page * perPage);

  // Selection; names that are no longer listed (deleted elsewhere, other
  // search) are ignored
  const [selectedState, setSelected] = React.useState<string[]>([]);
  const selected = selectedState.filter((name) =>
    locations.some((l) => l.idnsname === name)
  );
  const [isAddOpen, setIsAddOpen] = React.useState(false);
  const [isDeleteOpen, setIsDeleteOpen] = React.useState(false);
  const [deleteErrors, setDeleteErrors] = React.useState<string[]>([]);

  const onDelete = () => {
    setDeleteErrors([]);
    deleteLocations(selected).then((response) => {
      if ("error" in response) {
        setDeleteErrors([describeError(response.error)]);
        return;
      }
      const outcome = response.data;
      if (outcome.succeeded.length > 0) {
        dispatch(
          addAlert({
            name: "delete-locations-success",
            title: t("locations.deleted", {
              count: outcome.succeeded.length,
            }),
            variant: "success",
          })
        );
        alertMessages(dispatch, outcome.messages, "delete-locations");
      }
      if (outcome.errors.length > 0) {
        // keep the failed ones selected and show why
        setSelected(outcome.errors.map((e) => e.name));
        setDeleteErrors(outcome.errors.map((e) => e.error.message));
      } else {
        setSelected([]);
        setIsDeleteOpen(false);
      }
    });
  };

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <SearchInputLayout
          dataCy="search"
          name="search"
          ariaLabel={t("locations.searchLabel")}
          placeholder={t("common:actions.search")}
        />
      ),
      toolbarItemVariant: ToolbarItemVariant.label,
      toolbarItemGap: { default: "gapMd" },
    },
    { key: 1, toolbarItemVariant: ToolbarItemVariant.separator },
    {
      key: 2,
      element: (
        <Button
          variant="secondary"
          data-cy="locations-button-refresh"
          onClick={() => query.refetch()}
          isDisabled={query.isFetching}
        >
          {t("common:actions.refresh")}
        </Button>
      ),
    },
    {
      key: 3,
      element: (
        <Button
          variant="secondary"
          data-cy="locations-button-delete"
          onClick={() => {
            setDeleteErrors([]);
            setIsDeleteOpen(true);
          }}
          isDisabled={selected.length === 0 || query.isFetching}
        >
          {t("common:actions.delete")}
        </Button>
      ),
    },
    {
      key: 4,
      element: (
        <Button
          variant="secondary"
          data-cy="locations-button-add"
          onClick={() => setIsAddOpen(true)}
          isDisabled={query.isFetching}
        >
          {t("common:actions.add")}
        </Button>
      ),
    },
    {
      key: 5,
      element: (
        <ListPagination
          itemCount={locations.length}
          widgetId="locations-pagination-top"
        />
      ),
      toolbarItemAlignment: { default: "alignEnd" },
    },
  ];

  return (
    <PageLayout
      title={t("locations.title")}
      pathname="locations"
      hasAlerts
      toolbarItems={toolbarItems}
      pagination={
        <ListPagination
          itemCount={locations.length}
          variant="bottom"
          widgetId="locations-pagination-bottom"
        />
      }
      modals={
        <>
          {isAddOpen && (
            <AddLocationModal onClose={() => setIsAddOpen(false)} />
          )}
          {isDeleteOpen && (
            <ConfirmListModal
              dataCy="delete-locations-modal"
              title={t("locations.deleteTitle")}
              question={t("locations.deleteQuestion", {
                count: selected.length,
              })}
              items={selected}
              confirmLabel={t("common:actions.delete")}
              isLoading={isDeleting}
              errors={deleteErrors}
              errorTitle={t("locations.deleteFailed")}
              onConfirm={onDelete}
              onClose={() => setIsDeleteOpen(false)}
            />
          )}
        </>
      }
    >
      <Flex direction={{ default: "column" }} className="pf-v6-u-px-lg">
        {query.isError && (
          <FlexItem>
            <LoadError
              title={t("locations.loadError")}
              error={query.error}
              onRetry={() => query.refetch()}
              dataCy="locations-error"
            />
          </FlexItem>
        )}
        <FlexItem>
          <TopologyTable<IpaLocation>
            ariaLabel={t("locations.title")}
            dataCy="locations-table"
            rows={shown}
            rowKey={(location) => location.idnsname}
            isLoading={query.isFetching}
            emptyText={t("locations.empty")}
            selection={{ selected, onChange: setSelected }}
            columns={[
              {
                key: "idnsname",
                title: t("locations.fields.name"),
                render: (location) => (
                  <Link
                    to={"/locations/" + encodeURIComponent(location.idnsname)}
                    data-cy={"locations-link-" + location.idnsname}
                  >
                    {location.idnsname}
                  </Link>
                ),
              },
              {
                key: "description",
                title: t("locations.fields.description"),
              },
            ]}
          />
        </FlexItem>
      </Flex>
    </PageLayout>
  );
};

export default Locations;
