import React from "react";
// PatternFly
import { Pagination, PaginationVariant } from "@patternfly/react-core";
// i18n
import { useTranslation } from "src/i18n";

const PER_PAGE_OPTIONS = [10, 20, 50, 100];

interface PropsToPagination {
  itemCount: number;
  page: number;
  perPage: number;
  onSetPage: (page: number) => void;
  onPerPageSelect: (perPage: number) => void;
  /** Id prefix; PatternFly appends the variant ("-top" / "-bottom"). */
  widgetId: string;
  variant?: "top" | "bottom";
  isDisabled?: boolean;
}

/** Pagination of the HBAC test lists with translated labels. */
const HbacTestPagination = (props: PropsToPagination) => {
  const { t } = useTranslation("hbactest");
  // keep the current page size selectable (user preference may differ)
  const perPageOptions = Array.from(
    new Set([...PER_PAGE_OPTIONS, props.perPage])
  )
    .sort((a, b) => a - b)
    .map((value) => ({ title: String(value), value }));

  return (
    <Pagination
      itemCount={props.itemCount}
      page={props.page}
      perPage={props.perPage}
      perPageOptions={perPageOptions}
      widgetId={props.widgetId}
      data-cy={`${props.widgetId}-${props.variant ?? "top"}`}
      variant={
        props.variant === "bottom"
          ? PaginationVariant.bottom
          : PaginationVariant.top
      }
      isCompact={props.variant !== "bottom"}
      isDisabled={props.isDisabled}
      onSetPage={(_event, page) => props.onSetPage(page)}
      onPerPageSelect={(_event, perPage) => props.onPerPageSelect(perPage)}
      titles={{
        itemsPerPage: t("pagination.itemsPerPage"),
        perPageSuffix: t("pagination.perPageSuffix"),
        ofWord: t("pagination.ofWord"),
        page: t("pagination.page"),
        pages: t("pagination.pages"),
        toFirstPageAriaLabel: t("pagination.toFirstPage"),
        toPreviousPageAriaLabel: t("pagination.toPreviousPage"),
        toNextPageAriaLabel: t("pagination.toNextPage"),
        toLastPageAriaLabel: t("pagination.toLastPage"),
        currPageAriaLabel: t("pagination.currentPage"),
        paginationAriaLabel: t("pagination.paginationLabel"),
        optionsToggleAriaLabel: t("pagination.optionsToggle"),
      }}
    />
  );
};

export default HbacTestPagination;
