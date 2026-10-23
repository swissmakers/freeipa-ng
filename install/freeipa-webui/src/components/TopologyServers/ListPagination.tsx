import React from "react";
// PatternFly
import { Pagination, PaginationVariant } from "@patternfly/react-core";
// React Router
import { useSearchParams } from "react-router";
// Hooks
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
import { usePreferences } from "src/preferences/preferences";
// i18n
import { useTranslation } from "src/i18n";

interface ListPaginationProps {
  itemCount: number;
  variant?: "top" | "bottom";
  widgetId: string;
}

const PER_PAGE_VALUES = [10, 20, 50, 100];

/**
 * Pagination of the list pages of the topology-servers area, bound to the
 * URL parameters `p` and `size` (like PaginationLayout), with translated
 * labels.
 */
const ListPagination = (props: ListPaginationProps) => {
  const { t } = useTranslation("topology-servers");
  const { page, perPage, setPage } = useListPageSearchParams();
  const { tablePageSize } = usePreferences();
  const [, setParams] = useSearchParams();

  // one URL update for both values
  const setPageAndPerPage = (newPage: number, newPerPage: number) => {
    setParams(
      (current) => {
        const next = new URLSearchParams(current);
        if (newPerPage !== tablePageSize) {
          next.set("size", String(newPerPage));
        } else {
          next.delete("size");
        }
        if (newPage > 1) {
          next.set("p", String(newPage));
        } else {
          next.delete("p");
        }
        return next;
      },
      { replace: true }
    );
  };

  const perPageOptions = Array.from(new Set([...PER_PAGE_VALUES, perPage]))
    .sort((a, b) => a - b)
    .map((value) => ({ title: String(value), value }));

  return (
    <Pagination
      itemCount={props.itemCount}
      page={page}
      perPage={perPage}
      perPageOptions={perPageOptions}
      widgetId={props.widgetId}
      variant={
        props.variant === "bottom"
          ? PaginationVariant.bottom
          : PaginationVariant.top
      }
      isCompact={props.variant !== "bottom"}
      onSetPage={(_event, newPage) => setPage(newPage)}
      onPerPageSelect={(_event, newPerPage, newPage) =>
        setPageAndPerPage(Math.max(1, newPage), Math.max(1, newPerPage))
      }
      titles={{
        itemsPerPage: t("pagination.itemsPerPage"),
        perPageSuffix: t("pagination.perPageSuffix"),
        ofWord: t("pagination.of"),
        toFirstPageAriaLabel: t("pagination.firstPage"),
        toPreviousPageAriaLabel: t("pagination.previousPage"),
        toNextPageAriaLabel: t("pagination.nextPage"),
        toLastPageAriaLabel: t("pagination.lastPage"),
        optionsToggleAriaLabel: t("pagination.itemsPerPage"),
        currPageAriaLabel: t("pagination.currentPage"),
        paginationAriaLabel: t("pagination.label"),
      }}
    />
  );
};

export default ListPagination;
