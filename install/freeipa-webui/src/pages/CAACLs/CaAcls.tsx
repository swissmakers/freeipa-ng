import React from "react";
// PatternFly
import {
  Alert,
  Button,
  SearchInput,
  ToolbarItemVariant,
} from "@patternfly/react-core";
// React Router
import { useSearchParams } from "react-router";
// Layouts
import PageLayout from "src/components/layouts/PageLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
// Components
import CaAclsTable from "./CaAclsTable";
import CaAclPagination from "./CaAclPagination";
// Modals
import AddCaAclModal from "src/components/modals/CaAclModals/AddCaAclModal";
import CaAclActionModal, {
  CaAclAction,
} from "src/components/modals/CaAclModals/CaAclActionModal";
// Hooks
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
// RPC
import { useCaaclFindQuery } from "src/services/rpcCaAcls";
import { describeError } from "src/services/rpcErrors";
// i18n
import { useTranslation } from "src/i18n";

/**
 * CA ACLs search page (legacy caacl search facet): search, add, delete,
 * enable and disable.
 */
const CaAcls = () => {
  const { t } = useTranslation("caacl");
  const { page, setPage, perPage, setPerPage, searchValue } =
    useListPageSearchParams();
  const [, setParams] = useSearchParams();

  const query = useCaaclFindQuery({ searchValue });
  const caAcls = query.data?.caAcls ?? [];
  const isLoading = query.isFetching;

  // Client-side pagination (sizelimit 0); stay on an existing page
  const lastPage = Math.max(1, Math.ceil(caAcls.length / perPage));
  const currentPage = Math.min(page, lastPage);
  const shown = caAcls.slice(
    (currentPage - 1) * perPage,
    currentPage * perPage
  );

  // Selection (primary keys) of entries that are still listed
  const [selectedState, setSelected] = React.useState<string[]>([]);
  const listed = new Set(caAcls.map((acl) => acl.cn));
  const selected = selectedState.filter((cn) => listed.has(cn));

  const onSelect = (cns: string[], isSelected: boolean) =>
    setSelected((prev) =>
      isSelected
        ? Array.from(new Set([...prev, ...cns]))
        : prev.filter((cn) => !cns.includes(cn))
    );

  const selectedAcls = caAcls.filter((acl) => selected.includes(acl.cn));
  const toEnable = selectedAcls
    .filter((acl) => !acl.ipaenabledflag)
    .map((acl) => acl.cn);
  const toDisable = selectedAcls
    .filter((acl) => acl.ipaenabledflag)
    .map((acl) => acl.cn);

  // Search: committed to the URL (?search=), page reset
  const [searchInput, setSearchInput] = React.useState(searchValue);
  const [committedSearch, setCommittedSearch] = React.useState(searchValue);
  if (committedSearch !== searchValue) {
    // URL changed (navigation): show the new criteria in the input
    setCommittedSearch(searchValue);
    setSearchInput(searchValue);
  }
  const commitSearch = (value: string) => {
    if (value === searchValue) {
      // same criteria: search again
      query.refetch();
      return;
    }
    setParams(
      (params) => {
        if (value !== "") {
          params.set("search", value);
        } else {
          params.delete("search");
        }
        params.delete("p");
        return params;
      },
      { replace: true }
    );
  };

  // Modals
  const [showAdd, setShowAdd] = React.useState(false);
  const [action, setAction] = React.useState<CaAclAction | null>(null);
  const actionTargets =
    action === "enable"
      ? toEnable
      : action === "disable"
        ? toDisable
        : selected;

  const onRefresh = () => {
    setSelected([]);
    query.refetch();
  };

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <SearchInput
          data-cy="search"
          name="search"
          aria-label={t("list.searchPlaceholder")}
          placeholder={t("list.searchPlaceholder")}
          value={searchInput}
          onChange={(_event, value) => setSearchInput(value)}
          onSearch={(_event, value) => commitSearch(value)}
          onClear={() => {
            setSearchInput("");
            commitSearch("");
          }}
          submitSearchButtonLabel={t("common:actions.search")}
          resetButtonLabel={t("common:actions.reset")}
          isDisabled={isLoading}
        />
      ),
      // not the "label" variant: it is aria-hidden
      toolbarItemGap: { default: "gapMd" },
    },
    {
      key: 1,
      toolbarItemVariant: ToolbarItemVariant.separator,
    },
    {
      key: 2,
      element: (
        <Button
          variant="secondary"
          size="sm"
          data-cy="ca-acls-button-refresh"
          onClick={onRefresh}
          isDisabled={isLoading}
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
          size="sm"
          data-cy="ca-acls-button-delete"
          onClick={() => setAction("delete")}
          isDisabled={selected.length === 0 || isLoading}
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
          size="sm"
          data-cy="ca-acls-button-add"
          onClick={() => setShowAdd(true)}
          isDisabled={isLoading}
        >
          {t("common:actions.add")}
        </Button>
      ),
    },
    {
      key: 5,
      element: (
        <Button
          variant="secondary"
          size="sm"
          data-cy="ca-acls-button-disable"
          onClick={() => setAction("disable")}
          isDisabled={toDisable.length === 0 || isLoading}
        >
          {t("common:actions.disable")}
        </Button>
      ),
    },
    {
      key: 6,
      element: (
        <Button
          variant="secondary"
          size="sm"
          data-cy="ca-acls-button-enable"
          onClick={() => setAction("enable")}
          isDisabled={toEnable.length === 0 || isLoading}
        >
          {t("common:actions.enable")}
        </Button>
      ),
    },
    {
      key: 7,
      element:
        selected.length > 0 ? (
          <span data-cy="ca-acls-selected-count" aria-live="polite">
            {t("list.selected", { count: selected.length })}
          </span>
        ) : undefined,
    },
    {
      key: 8,
      element: (
        <CaAclPagination
          itemCount={caAcls.length}
          page={currentPage}
          perPage={perPage}
          onSetPage={setPage}
          onPerPageSelect={(value) => {
            setPerPage(value);
            setPage(1);
          }}
          widgetId="ca-acls-pagination-top"
          isCompact
        />
      ),
      toolbarItemAlignment: { default: "alignEnd" },
    },
  ];

  return (
    <PageLayout
      title={t("list.title")}
      pathname="ca-acls"
      hasAlerts
      toolbarItems={toolbarItems}
      pagination={
        <CaAclPagination
          itemCount={caAcls.length}
          page={currentPage}
          perPage={perPage}
          onSetPage={setPage}
          onPerPageSelect={(value) => {
            setPerPage(value);
            setPage(1);
          }}
          widgetId="ca-acls-pagination-bottom"
          variant="bottom"
        />
      }
      modals={
        <>
          <AddCaAclModal show={showAdd} onClose={() => setShowAdd(false)} />
          {action !== null && (
            <CaAclActionModal
              action={action}
              show
              cns={actionTargets}
              onClose={() => setAction(null)}
              onDone={() => setSelected([])}
            />
          )}
        </>
      }
    >
      {query.isError ? (
        <Alert
          data-cy="ca-acls-load-error"
          variant="danger"
          isInline
          title={t("list.loadError")}
          className="pf-v6-u-mt-md"
        >
          {describeError(query.error)}
        </Alert>
      ) : (
        <CaAclsTable
          caAcls={shown}
          isLoading={isLoading}
          selected={selected}
          onSelect={onSelect}
        />
      )}
    </PageLayout>
  );
};

export default CaAcls;
