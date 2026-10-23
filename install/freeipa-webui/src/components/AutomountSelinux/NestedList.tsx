import React from "react";
// PatternFly
import {
  Button,
  PageSection,
  Toolbar,
  ToolbarContent,
  ToolbarGroup,
  ToolbarItem,
} from "@patternfly/react-core";
// Components
import SearchInputLayout from "src/components/layouts/SearchInputLayout";
import AreaPagination from "./AreaPagination";
import EntryTable, { EntryColumn } from "./EntryTable";
import { ErrorState, RequestError } from "./States";
// Hooks
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
import { usePreferences } from "src/preferences/preferences";
// React Router
import { useSearchParams } from "react-router";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToNestedList<T> {
  /** Prefix of the toolbar `data-cy`s ("automount-maps" → "automount-maps-button-add"). */
  dataCy: string;
  searchAriaLabel: string;
  searchPlaceholder: string;
  tableId: string;
  tableAriaLabel: string;
  emptyText: string;
  /** All entries matching the search (paginated here). */
  entries: T[];
  rowId: (entry: T) => string;
  columns: EntryColumn<T>[];
  isFetching: boolean;
  error: RequestError;
  errorTitle: string;
  selected: string[];
  onSelectedChange: (ids: string[]) => void;
  canAdd: boolean;
  canDelete: boolean;
  onRefresh: () => void;
  onAdd: () => void;
  onDelete: () => void;
  /** Extra toolbar items (left of Refresh). */
  extraActions?: React.ReactNode;
}

/**
 * Nested search of a details page (legacy `nested_search` facet): search
 * (server side, `?search=`), refresh, delete, add and a paginated table
 * (`?p=`, `?size=`).
 */
const NestedList = <T,>(props: PropsToNestedList<T>) => {
  const { t } = useTranslation("automount-selinux");
  const { page, perPage } = useListPageSearchParams();
  const [, setParams] = useSearchParams();
  const { tablePageSize } = usePreferences();

  // stay on an existing page when entries disappear
  const lastPage = Math.max(1, Math.ceil(props.entries.length / perPage));
  const currentPage = Math.min(page, lastPage);
  const firstIdx = (currentPage - 1) * perPage;
  const shown = props.entries.slice(firstIdx, firstIdx + perPage);

  // one URL update for page and page size (`?p=`, `?size=`)
  const onPaginationChange = (newPage: number, newPerPage: number) =>
    setParams(
      (params) => {
        if (newPage > 1) params.set("p", String(newPage));
        else params.delete("p");
        if (newPerPage !== tablePageSize)
          params.set("size", String(newPerPage));
        else params.delete("size");
        return params;
      },
      { replace: true }
    );

  const pagination = (variant: "top" | "bottom") => (
    <AreaPagination
      widgetId={`${props.tableId}-pagination-${variant}`}
      itemCount={props.entries.length}
      page={currentPage}
      perPage={perPage}
      onChange={onPaginationChange}
      isCompact={variant === "top"}
      variant={variant}
    />
  );

  return (
    <PageSection hasBodyWrapper={false} className="pf-v6-u-pt-md">
      <Toolbar>
        <ToolbarContent>
          <ToolbarItem>
            <SearchInputLayout
              dataCy="search"
              name="search"
              ariaLabel={props.searchAriaLabel}
              placeholder={props.searchPlaceholder}
            />
          </ToolbarItem>
          <ToolbarItem variant="separator" />
          <ToolbarGroup>
            {props.extraActions}
            <ToolbarItem>
              <Button
                variant="secondary"
                data-cy={props.dataCy + "-button-refresh"}
                onClick={props.onRefresh}
                isDisabled={props.isFetching}
              >
                {t("common:actions.refresh")}
              </Button>
            </ToolbarItem>
            <ToolbarItem>
              <Button
                variant="secondary"
                data-cy={props.dataCy + "-button-delete"}
                onClick={props.onDelete}
                isDisabled={
                  !props.canDelete ||
                  props.selected.length === 0 ||
                  props.isFetching
                }
              >
                {t("common:actions.delete")}
              </Button>
            </ToolbarItem>
            <ToolbarItem>
              <Button
                variant="secondary"
                data-cy={props.dataCy + "-button-add"}
                onClick={props.onAdd}
                isDisabled={!props.canAdd || props.isFetching}
              >
                {t("common:actions.add")}
              </Button>
            </ToolbarItem>
          </ToolbarGroup>
          <ToolbarItem align={{ default: "alignEnd" }}>
            {pagination("top")}
          </ToolbarItem>
        </ToolbarContent>
      </Toolbar>
      {props.error ? (
        <ErrorState
          title={props.errorTitle}
          error={props.error}
          dataCy={props.tableId + "-error"}
          onRetry={props.onRefresh}
        />
      ) : (
        <EntryTable
          tableId={props.tableId}
          ariaLabel={props.tableAriaLabel}
          entries={shown}
          rowId={props.rowId}
          columns={props.columns}
          selectable={props.canDelete}
          selected={props.selected}
          onSelectedChange={props.onSelectedChange}
          isLoading={props.isFetching}
          emptyText={props.emptyText}
        />
      )}
      {pagination("bottom")}
    </PageSection>
  );
};

export default NestedList;
