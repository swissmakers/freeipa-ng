import React from "react";
// PatternFly
import {
  Button,
  Dropdown,
  DropdownItem,
  DropdownList,
  Flex,
  FlexItem,
  MenuToggle,
  PageSection,
  PaginationVariant,
  ToolbarItemVariant,
} from "@patternfly/react-core";
import { EllipsisVIcon } from "@patternfly/react-icons";
// React Router
import { useNavigate } from "react-router";
// Layouts
import TitleLayout from "src/components/layouts/TitleLayout";
import ToolbarLayout, {
  ToolbarItem,
} from "src/components/layouts/ToolbarLayout";
import SearchInputLayout from "src/components/layouts/SearchInputLayout";
import PaginationLayout from "src/components/layouts/PaginationLayout";
// Components
import VaultsTable from "src/components/Vaults/VaultsTable";
import VaultErrorState from "src/components/Vaults/VaultErrorState";
// Modals
import AddVaultModal from "src/components/modals/VaultModals/AddVaultModal";
import DeleteVaultsModal from "src/components/modals/VaultModals/DeleteVaultsModal";
// i18n
import { useTranslation } from "src/i18n";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
// Redux
import { useAppSelector } from "src/store/hooks";
// RPC
import { useVaultFindQuery, VaultRef } from "src/services/rpcVaults";
// Utils
import {
  containerOfVault,
  SCOPE_PATHNAME,
  SCOPE_TITLE_KEY,
  Vault,
  vaultContainerPath,
  vaultKey,
  VaultScope,
} from "src/utils/vaultUtils";

interface PropsToVaultsList {
  scope: VaultScope;
}

/**
 * Vault search pages (legacy vault.js facets search, user_search,
 * service_search, shared_search): all vaults of the scope (sizelimit 0),
 * paginated in the browser, with add and delete.
 */
const VaultsList = ({ scope }: PropsToVaultsList) => {
  const { t } = useTranslation("vaults");
  const navigate = useNavigate();
  const pathname = SCOPE_PATHNAME[scope];
  useUpdateRoute({ pathname });

  const profile = useAppSelector((state) => state.global.profile);
  const isSelfService = profile !== "admin";

  const { page, perPage, searchValue } = useListPageSearchParams();
  const query = useVaultFindQuery({ scope, criteria: searchValue });

  const vaults = React.useMemo(
    () =>
      [...(query.data ?? [])].sort(
        (a, b) =>
          a.cn.localeCompare(b.cn) ||
          (a.username + a.service).localeCompare(b.username + b.service)
      ),
    [query.data]
  );
  const shown = vaults.slice((page - 1) * perPage, page * perPage);

  // Selection: key -> vault (kept across pages)
  const [selected, setSelected] = React.useState<Record<string, VaultRef>>({});
  const onSelect = (rows: Vault[], isSelected: boolean) =>
    setSelected((current) => {
      const next = { ...current };
      for (const vault of rows) {
        const container = containerOfVault(vault, scope);
        const key = vaultKey(vault.cn, container);
        if (isSelected) next[key] = { cn: vault.cn, container };
        else delete next[key];
      }
      return next;
    });
  // selections of vaults that are gone (deleted, filtered) do not count
  const existingKeys = React.useMemo(
    () =>
      new Set(
        (query.data ?? []).map((v) =>
          vaultKey(v.cn, containerOfVault(v, scope))
        )
      ),
    [query.data, scope]
  );
  const selectedEntries = Object.entries(selected).filter(([key]) =>
    existingKeys.has(key)
  );

  const [showAdd, setShowAdd] = React.useState(false);
  const [showDelete, setShowDelete] = React.useState(false);
  const [isKebabOpen, setIsKebabOpen] = React.useState(false);

  const isBusy = query.isFetching;
  const selectedRefs = selectedEntries.map(([, ref]) => ref);
  const title = t(SCOPE_TITLE_KEY[scope]);

  const containerLink =
    scope === "my"
      ? vaultContainerPath({ kind: "own" })
      : scope === "shared"
        ? vaultContainerPath({ kind: "shared" })
        : undefined;

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <SearchInputLayout
          dataCy="search"
          name="search"
          ariaLabel={t("list.searchAria")}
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
          size="sm"
          data-cy="vaults-button-refresh"
          onClick={() => query.refetch()}
          isDisabled={isBusy}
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
          data-cy="vaults-button-delete"
          onClick={() => setShowDelete(true)}
          isDisabled={selectedRefs.length === 0 || isBusy}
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
          data-cy="vaults-button-add"
          onClick={() => setShowAdd(true)}
          isDisabled={isBusy}
        >
          {t("common:actions.add")}
        </Button>
      ),
    },
  ];
  if (containerLink) {
    toolbarItems.push({
      key: 5,
      element: (
        <Dropdown
          data-cy="vaults-kebab-dropdown"
          isOpen={isKebabOpen}
          onOpenChange={setIsKebabOpen}
          onSelect={() => setIsKebabOpen(false)}
          popperProps={{ preventOverflow: true, position: "right" }}
          toggle={(toggleRef) => (
            <MenuToggle
              ref={toggleRef}
              data-cy="vaults-kebab"
              variant="plain"
              aria-label={t("list.moreActions")}
              isExpanded={isKebabOpen}
              onClick={() => setIsKebabOpen(!isKebabOpen)}
              icon={<EllipsisVIcon />}
            />
          )}
        >
          <DropdownList>
            <DropdownItem
              data-cy="vaults-kebab-container"
              onClick={() => navigate(containerLink)}
            >
              {t("list.containerAction")}
            </DropdownItem>
          </DropdownList>
        </Dropdown>
      ),
    });
  }
  toolbarItems.push({
    key: 6,
    element: (
      <PaginationLayout
        list={vaults}
        totalCount={vaults.length}
        widgetId="vaults-pagination-top"
        isCompact
      />
    ),
    toolbarItemAlignment: { default: "alignEnd" },
  });

  return (
    <div>
      <PageSection hasBodyWrapper={false}>
        <TitleLayout id="vaults-title" headingLevel="h1" text={title} />
      </PageSection>
      <PageSection hasBodyWrapper={false} isFilled={false}>
        <Flex direction={{ default: "column" }}>
          <FlexItem>
            <ToolbarLayout toolbarItems={toolbarItems} />
          </FlexItem>
          <FlexItem style={{ flex: "0 0 auto" }}>
            {query.isError ? (
              <VaultErrorState
                error={query.error}
                onRetry={() => query.refetch()}
              />
            ) : (
              <VaultsTable
                scope={scope}
                vaults={shown}
                isLoading={isBusy}
                ariaLabel={t("list.tableAria", { title })}
                tableId={pathname + "-table"}
                selection={{
                  selectedKeys: selectedEntries.map(([key]) => key),
                  onSelect,
                }}
              />
            )}
          </FlexItem>
          <FlexItem style={{ flex: "0 0 auto", position: "sticky", bottom: 0 }}>
            <PaginationLayout
              list={vaults}
              totalCount={vaults.length}
              variant={PaginationVariant.bottom}
              widgetId="vaults-pagination-bottom"
            />
          </FlexItem>
        </Flex>
      </PageSection>
      <AddVaultModal
        isOpen={showAdd}
        onClose={() => setShowAdd(false)}
        title={t("add.title")}
        onRefresh={() => query.refetch()}
        scope={scope}
        isSelfService={isSelfService}
      />
      <DeleteVaultsModal
        isOpen={showDelete}
        onClose={() => setShowDelete(false)}
        vaults={selectedRefs}
        onDeleted={() => setSelected({})}
      />
    </div>
  );
};

export default VaultsList;
