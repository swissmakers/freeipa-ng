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
import {
  DeleteCertProfilesModal,
  ImportCertProfileModal,
} from "src/components/CasProfiles/modals/CertProfileModals";
// Hooks
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useCertprofileFindQuery } from "src/services/rpcCasProfiles";
// Utils
import { CertProfile, updateSelection } from "src/utils/casProfilesUtils";

const PATHNAME = "certificate-profiles";

/**
 * Certificate profiles: search facet of the legacy `certprofile` entity
 * (ID, description, store issued certificates) with delete and, new,
 * import (certprofile_import).
 */
const CertificateProfiles = () => {
  const { t } = useTranslation("cas-profiles");
  const { page, perPage, setPage, searchValue } = useListPageSearchParams();

  const query = useCertprofileFindQuery(searchValue);
  const entries = query.data?.entries ?? [];
  const isBusy = query.isFetching;

  // Client-side pagination of all matching profiles (sizelimit 0)
  const lastPage = Math.max(1, Math.ceil(entries.length / perPage));
  React.useEffect(() => {
    if (!isBusy && page > lastPage) setPage(lastPage);
  }, [isBusy, page, lastPage]);
  const pageEntries = entries.slice((page - 1) * perPage, page * perPage);

  const [selected, setSelected] = React.useState<string[]>([]);

  const [showImport, setShowImport] = React.useState(false);
  const [showDelete, setShowDelete] = React.useState(false);

  const columns: EntryTableColumn<CertProfile>[] = [
    { key: "cn", label: t("profile.fields.cn"), render: (p) => p.cn },
    {
      key: "description",
      label: t("profile.fields.description"),
      render: (p) => p.description,
    },
    {
      key: "ipacertprofilestoreissued",
      label: t("profile.fields.ipacertprofilestoreissued"),
      render: (p) =>
        p.ipacertprofilestoreissued
          ? t("common:labels.yes")
          : t("common:labels.no"),
    },
  ];

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <ListSearch
          ariaLabel={t("profile.list.searchLabel")}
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
          dataCy="certificate-profiles-button-refresh"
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
          dataCy="certificate-profiles-button-delete"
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
          dataCy="certificate-profiles-button-import"
          onClickHandler={() => setShowImport(true)}
          isDisabled={isBusy}
        >
          {t("actions.import")}
        </SecondaryButton>
      ),
    },
    {
      key: 5,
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
      title={t("profile.list.title")}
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
          <ImportCertProfileModal
            isOpen={showImport}
            onClose={() => setShowImport(false)}
          />
          <DeleteCertProfilesModal
            isOpen={showDelete}
            names={selected}
            onClose={() => setShowDelete(false)}
            onDone={(names) =>
              setSelected((current) => updateSelection(current, names, false))
            }
          />
        </>
      }
    >
      {query.isError ? (
        <ErrorAlert
          title={t("profile.list.loadFailed")}
          error={query.error}
          dataCy="certificate-profiles-error"
          onRetry={() => query.refetch()}
        />
      ) : (
        <EntryTable
          dataCy={PATHNAME}
          ariaLabel={t("profile.list.title")}
          entries={pageEntries}
          pkOf={(p) => p.cn}
          columns={columns}
          linkTo={(p) => `/${PATHNAME}/${encodeURIComponent(p.cn)}`}
          isLoading={isBusy}
          emptyText={t("profile.list.empty")}
          selected={selected}
          onSelect={(names, isSelected) =>
            setSelected((current) =>
              updateSelection(current, names, isSelected)
            )
          }
        />
      )}
    </PageLayout>
  );
};

export default CertificateProfiles;
