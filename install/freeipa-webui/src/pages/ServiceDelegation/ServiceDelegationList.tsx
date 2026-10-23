import React from "react";
// PatternFly
import {
  Alert,
  AlertActionLink,
  Button,
  Content,
  Label,
  PaginationVariant,
  ToolbarItemVariant,
} from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
// React Router
import { Link, useNavigate } from "react-router";
// Layouts
import PageLayout from "src/components/layouts/PageLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
import SearchInputLayout from "src/components/layouts/SearchInputLayout";
import PaginationLayout from "src/components/layouts/PaginationLayout";
// Components
import AddServiceDelegationModal from "src/components/ServiceDelegation/AddServiceDelegationModal";
import DeleteServiceDelegationsModal from "src/components/ServiceDelegation/DeleteServiceDelegationsModal";
// Hooks
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
import {
  SelectTd,
  SelectTh,
} from "src/components/ServiceDelegation/SelectCells";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useServiceDelegationFindQuery } from "src/services/rpcServiceDelegation";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  isProtectedServiceDelegation,
  ServiceDelegation,
  ServiceDelegationKind,
  serviceDelegationPath,
} from "src/utils/miscConfigUtils";

interface ServiceDelegationListProps {
  kind: ServiceDelegationKind;
}

/**
 * List of service delegation rules or targets (resource-based constrained
 * delegation, S4U2Proxy): search, add, delete. Not in the legacy UI
 * (freeipa-webui issue #1150).
 */
const ServiceDelegationList = ({ kind }: ServiceDelegationListProps) => {
  const { t } = useTranslation("misc-config");
  const navigate = useNavigate();
  const path = serviceDelegationPath(kind);
  const k = (key: "title" | "description" | "empty" | "searchLabel") =>
    `serviceDelegation.${kind}.${key}` as const;

  const { page, perPage, searchValue } = useListPageSearchParams();
  const query = useServiceDelegationFindQuery({ kind, criteria: searchValue });
  const items = React.useMemo(() => query.data?.items ?? [], [query.data]);

  const [selected, setSelected] = React.useState<string[]>([]);
  const [isAddOpen, setIsAddOpen] = React.useState(false);
  const [isDeleteOpen, setIsDeleteOpen] = React.useState(false);

  // Keep only selections that are still listed
  const stillListed = selected.filter((cn) =>
    items.some((item) => item.cn === cn)
  );
  if (!query.isFetching && stillListed.length !== selected.length) {
    setSelected(stillListed);
  }

  const firstIdx = (page - 1) * perPage;
  const shown = items.slice(firstIdx, firstIdx + perPage);
  const selectableShown = shown.filter(
    (item) => !isProtectedServiceDelegation(kind, item.cn)
  );
  const allShownSelected =
    selectableShown.length > 0 &&
    selectableShown.every((item) => selected.includes(item.cn));

  const toggle = (cn: string, isSelecting: boolean) =>
    setSelected((list) =>
      isSelecting ? [...list, cn] : list.filter((v) => v !== cn)
    );

  const toggleShown = (isSelecting: boolean) => {
    const names = selectableShown.map((item) => item.cn);
    setSelected((list) =>
      isSelecting
        ? Array.from(new Set([...list, ...names]))
        : list.filter((cn) => !names.includes(cn))
    );
  };

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <SearchInputLayout
          dataCy="search"
          name="search"
          ariaLabel={t(k("searchLabel"))}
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
          data-cy={path + "-button-refresh"}
          isDisabled={query.isFetching}
          onClick={() => query.refetch()}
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
          data-cy={path + "-button-delete"}
          isDisabled={selected.length === 0 || query.isFetching}
          onClick={() => setIsDeleteOpen(true)}
        >
          {t("common:actions.delete")}
        </Button>
      ),
    },
    {
      key: 4,
      element: (
        <Button
          variant="primary"
          data-cy={path + "-button-add"}
          isDisabled={query.isFetching}
          onClick={() => setIsAddOpen(true)}
        >
          {t("common:actions.add")}
        </Button>
      ),
    },
    {
      key: 5,
      element: (
        <PaginationLayout
          list={items}
          totalCount={items.length}
          widgetId="pagination-options-menu-top"
          isCompact
        />
      ),
      toolbarItemAlignment: { default: "alignEnd" },
    },
  ];

  const renderList = (values: string[]) =>
    values.length === 0 ? (
      <span className="pf-v6-u-text-color-subtle">
        {t("common:labels.none")}
      </span>
    ) : (
      values.join(", ")
    );

  const row = (item: ServiceDelegation) => {
    const isProtected = isProtectedServiceDelegation(kind, item.cn);
    return (
      <Tr key={item.cn} id={item.cn}>
        <SelectTd
          label={t("serviceDelegation.selectValue", { value: item.cn })}
          onSelect={(isSelecting) => toggle(item.cn, isSelecting)}
          isSelected={selected.includes(item.cn)}
          isDisabled={isProtected}
        />
        <Td dataLabel={t("serviceDelegation.columns.name")}>
          <Link
            to={"/" + path + "/" + encodeURIComponent(item.cn)}
            data-cy={path + "-link-" + item.cn}
          >
            {item.cn}
          </Link>
          {isProtected && (
            <Label isCompact className="pf-v6-u-ml-sm" color="grey">
              {t("serviceDelegation.protected")}
            </Label>
          )}
        </Td>
        <Td dataLabel={t("serviceDelegation.columns.members")}>
          {renderList(item.memberPrincipals)}
        </Td>
        {kind === "rule" && (
          <Td dataLabel={t("serviceDelegation.columns.targets")}>
            {renderList(item.targets)}
          </Td>
        )}
      </Tr>
    );
  };

  const columnCount = kind === "rule" ? 4 : 3;

  return (
    <PageLayout
      title={t(k("title"))}
      pathname={path}
      hasAlerts
      toolbarItems={toolbarItems}
      pagination={
        <PaginationLayout
          list={items}
          totalCount={items.length}
          variant={PaginationVariant.bottom}
          widgetId="pagination-options-menu-bottom"
        />
      }
      modals={
        <>
          <AddServiceDelegationModal
            kind={kind}
            isOpen={isAddOpen}
            onClose={() => setIsAddOpen(false)}
            onAddAndEdit={(cn) =>
              navigate("/" + path + "/" + encodeURIComponent(cn))
            }
          />
          <DeleteServiceDelegationsModal
            kind={kind}
            names={selected}
            isOpen={isDeleteOpen}
            onClose={() => setIsDeleteOpen(false)}
            onDeleted={(names) =>
              setSelected((list) => list.filter((cn) => !names.includes(cn)))
            }
          />
        </>
      }
    >
      <div className="pf-v6-u-px-lg">
        <Content component="p" className="pf-v6-u-text-color-subtle">
          {t(k("description"))}
        </Content>
        {query.isError && (
          <Alert
            isInline
            variant="danger"
            title={t("serviceDelegation.loadError")}
            data-cy={path + "-error"}
            actionLinks={
              <AlertActionLink
                data-cy={path + "-button-retry"}
                onClick={() => query.refetch()}
              >
                {t("common:actions.retry")}
              </AlertActionLink>
            }
          >
            {describeError(query.error)}
          </Alert>
        )}
        <Table
          aria-label={t(k("title"))}
          variant="compact"
          data-cy={path + "-table"}
        >
          <Thead>
            <Tr>
              <SelectTh
                label={t("serviceDelegation.selectAll")}
                onSelect={(isSelecting) => toggleShown(isSelecting)}
                isSelected={allShownSelected}
                isDisabled={selectableShown.length === 0}
              />
              <Th>{t("serviceDelegation.columns.name")}</Th>
              <Th>{t("serviceDelegation.columns.members")}</Th>
              {kind === "rule" && (
                <Th>{t("serviceDelegation.columns.targets")}</Th>
              )}
            </Tr>
          </Thead>
          <Tbody>
            {query.isFetching && (
              <Tr>
                <Td colSpan={columnCount}>{t("common:labels.loading")}</Td>
              </Tr>
            )}
            {!query.isFetching && !query.isError && items.length === 0 && (
              <Tr>
                <Td colSpan={columnCount} data-cy={path + "-empty"}>
                  {t(k("empty"))}
                </Td>
              </Tr>
            )}
            {!query.isFetching && shown.map(row)}
          </Tbody>
        </Table>
      </div>
    </PageLayout>
  );
};

export default ServiceDelegationList;
