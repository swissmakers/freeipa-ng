import React from "react";
// PatternFly
import { PaginationVariant, ToolbarItemVariant } from "@patternfly/react-core";
// Layouts
import PageLayout from "src/components/layouts/PageLayout";
import SecondaryButton from "src/components/layouts/SecondaryButton";
import PaginationLayout from "src/components/layouts/PaginationLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
// Components
import ListSearch from "src/components/CasProfiles/ListSearch";
import EntryTable, {
  EntryTableColumn,
} from "src/components/CasProfiles/EntryTable";
import { ErrorAlert } from "src/components/CasProfiles/PageStates";
import AddCaModal from "src/components/CasProfiles/modals/AddCaModal";
import {
  DeleteCasModal,
  SetCasEnabledModal,
} from "src/components/CasProfiles/modals/CaModals";
// Hooks
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useCaFindQuery } from "src/services/rpcCasProfiles";
// Utils
import {
  CertificateAuthority,
  isMainCa,
  updateSelection,
} from "src/utils/casProfilesUtils";

const PATHNAME = "certificate-authorities";

/**
 * Certificate authorities: search facet of the legacy `ca` entity (name,
 * subject DN, description) with add, delete and, new, enable/disable.
 */
const CertificateAuthorities = () => {
  const { t } = useTranslation("cas-profiles");
  const { page, perPage, setPage, searchValue } = useListPageSearchParams();

  const query = useCaFindQuery(searchValue);
  const entries = query.data?.entries ?? [];
  const isBusy = query.isFetching;

  // Client-side pagination of all matching CAs (sizelimit 0)
  const lastPage = Math.max(1, Math.ceil(entries.length / perPage));
  React.useEffect(() => {
    if (!isBusy && page > lastPage) setPage(lastPage);
  }, [isBusy, page, lastPage]);
  const pageEntries = entries.slice((page - 1) * perPage, page * perPage);

  // Selection (CA names), kept across pages and searches; the IPA CA
  // cannot be selected
  const [selected, setSelected] = React.useState<string[]>([]);

  const [showAdd, setShowAdd] = React.useState(false);
  const [showDelete, setShowDelete] = React.useState(false);
  const [enableOp, setEnableOp] = React.useState<boolean | null>(null);

  const removeFromSelection = (names: string[]) =>
    setSelected((current) => updateSelection(current, names, false));

  const columns: EntryTableColumn<CertificateAuthority>[] = [
    { key: "cn", label: t("ca.fields.cn"), render: (ca) => ca.cn },
    {
      key: "ipacasubjectdn",
      label: t("ca.fields.ipacasubjectdn"),
      render: (ca) => ca.ipacasubjectdn,
    },
    {
      key: "description",
      label: t("ca.fields.description"),
      render: (ca) => ca.description,
    },
  ];

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <ListSearch
          ariaLabel={t("ca.list.searchLabel")}
          onResubmit={() => query.refetch()}
        />
      ),
      toolbarItemVariant: ToolbarItemVariant["search-filter"],
      toolbarItemGap: { default: "gapMd" },
    },
    { key: 1, toolbarItemVariant: ToolbarItemVariant.separator },
    {
      key: 2,
      element: (
        <SecondaryButton
          dataCy="certificate-authorities-button-refresh"
          onClickHandler={() => query.refetch()}
          isDisabled={isBusy}
        >
          {t("common:actions.refresh")}
        </SecondaryButton>
      ),
    },
    {
      key: 3,
      element: (
        <SecondaryButton
          dataCy="certificate-authorities-button-delete"
          onClickHandler={() => setShowDelete(true)}
          isDisabled={selected.length === 0 || isBusy}
        >
          {t("common:actions.delete")}
        </SecondaryButton>
      ),
    },
    {
      key: 4,
      element: (
        <SecondaryButton
          dataCy="certificate-authorities-button-add"
          onClickHandler={() => setShowAdd(true)}
          isDisabled={isBusy}
        >
          {t("common:actions.add")}
        </SecondaryButton>
      ),
    },
    {
      key: 5,
      element: (
        <SecondaryButton
          dataCy="certificate-authorities-button-disable"
          onClickHandler={() => setEnableOp(false)}
          isDisabled={selected.length === 0 || isBusy}
        >
          {t("common:actions.disable")}
        </SecondaryButton>
      ),
    },
    {
      key: 6,
      element: (
        <SecondaryButton
          dataCy="certificate-authorities-button-enable"
          onClickHandler={() => setEnableOp(true)}
          isDisabled={selected.length === 0 || isBusy}
        >
          {t("common:actions.enable")}
        </SecondaryButton>
      ),
    },
    {
      key: 7,
      element: (
        <PaginationLayout
          list={entries}
          totalCount={entries.length}
          widgetId="pagination-options-menu-top"
          isCompact
        />
      ),
      toolbarItemAlignment: { default: "alignEnd" },
    },
  ];

  return (
    <PageLayout
      title={t("ca.list.title")}
      pathname={PATHNAME}
      hasAlerts
      toolbarItems={toolbarItems}
      pagination={
        <PaginationLayout
          list={entries}
          totalCount={entries.length}
          variant={PaginationVariant.bottom}
          widgetId="pagination-options-menu-bottom"
        />
      }
      modals={
        <>
          <AddCaModal isOpen={showAdd} onClose={() => setShowAdd(false)} />
          <DeleteCasModal
            isOpen={showDelete}
            names={selected}
            onClose={() => setShowDelete(false)}
            onDone={removeFromSelection}
          />
          <SetCasEnabledModal
            isOpen={enableOp !== null}
            enable={enableOp === true}
            names={selected}
            onClose={() => setEnableOp(null)}
            onDone={removeFromSelection}
          />
        </>
      }
    >
      {query.isError ? (
        <ErrorAlert
          title={t("ca.list.loadFailed")}
          error={query.error}
          dataCy="certificate-authorities-error"
          onRetry={() => query.refetch()}
        />
      ) : (
        <EntryTable
          dataCy={PATHNAME}
          ariaLabel={t("ca.list.title")}
          entries={pageEntries}
          pkOf={(ca) => ca.cn}
          columns={columns}
          linkTo={(ca) => `/${PATHNAME}/${encodeURIComponent(ca.cn)}`}
          isLoading={isBusy}
          emptyText={t("ca.list.empty")}
          selected={selected}
          onSelect={(names, isSelected) =>
            setSelected((current) =>
              updateSelection(current, names, isSelected)
            )
          }
          isSelectable={(ca) => !isMainCa(ca.cn)}
        />
      )}
    </PageLayout>
  );
};

export default CertificateAuthorities;
