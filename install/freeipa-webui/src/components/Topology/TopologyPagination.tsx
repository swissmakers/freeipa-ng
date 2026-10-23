/**
 * Client-side pagination of the topology lists (URL parameters `p` and
 * `size`, like the other list pages) with translated labels.
 */
import React from "react";
// PatternFly
import { Pagination, PaginationVariant } from "@patternfly/react-core";
// Router
import { useSearchParams } from "react-router";
// Hooks
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
import { usePreferences } from "src/preferences/preferences";
// i18n
import { useTranslation } from "src/i18n";

interface TopologyPaginationProps {
  itemCount: number;
  widgetId: string;
  variant?: "top" | "bottom";
  isCompact?: boolean;
}

export const usePageSlice = <T,>(rows: T[]): T[] => {
  const { page, perPage } = useListPageSearchParams();
  const start = (page - 1) * perPage;
  return rows.slice(start, start + perPage);
};

const TopologyPagination = (props: TopologyPaginationProps) => {
  const { t } = useTranslation("topology-replication");
  const { page, perPage, setPage } = useListPageSearchParams();
  const { tablePageSize } = usePreferences();
  const [, setParams] = useSearchParams();

  // one URL update: new page size, back to the first page
  const onPerPageSelect = (newPerPage: number) =>
    setParams(
      (params) => {
        if (newPerPage === tablePageSize) {
          params.delete("size");
        } else {
          params.set("size", String(newPerPage));
        }
        params.delete("p");
        return params;
      },
      { replace: true }
    );

  return (
    <Pagination
      data-cy={props.widgetId}
      widgetId={props.widgetId}
      itemCount={props.itemCount}
      page={page}
      perPage={perPage}
      isCompact={props.isCompact}
      variant={
        props.variant === "bottom"
          ? PaginationVariant.bottom
          : PaginationVariant.top
      }
      onSetPage={(_event, newPage) => setPage(newPage)}
      onPerPageSelect={(_event, newPerPage) => onPerPageSelect(newPerPage)}
      titles={{
        page: t("pagination.page"),
        pages: t("pagination.pages"),
        itemsPerPage: t("pagination.itemsPerPage"),
        perPageSuffix: t("pagination.perPageSuffix"),
        ofWord: t("pagination.of"),
        toFirstPageAriaLabel: t("pagination.firstPage"),
        toPreviousPageAriaLabel: t("pagination.previousPage"),
        toNextPageAriaLabel: t("pagination.nextPage"),
        toLastPageAriaLabel: t("pagination.lastPage"),
        currPageAriaLabel: t("pagination.currentPage"),
        optionsToggleAriaLabel: t("pagination.options"),
        paginationAriaLabel: t("pagination.label"),
      }}
    />
  );
};

export default TopologyPagination;
