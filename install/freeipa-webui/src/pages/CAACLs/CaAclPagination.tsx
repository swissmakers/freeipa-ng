import React from "react";
// PatternFly
import { Pagination, PaginationVariant } from "@patternfly/react-core";
// i18n
import { useTranslation } from "src/i18n";

const DEFAULT_PER_PAGE_OPTIONS = [10, 20, 50, 100];
const SMALL_PER_PAGE_OPTIONS = [5, 10, 20, 50];

interface PropsToPagination {
  itemCount: number;
  page: number;
  perPage: number;
  onSetPage: (page: number) => void;
  onPerPageSelect: (perPage: number) => void;
  widgetId: string;
  variant?: "top" | "bottom";
  isCompact?: boolean;
  /** Smaller page sizes for tables inside the settings page. */
  small?: boolean;
  className?: string;
}

/** PatternFly pagination with translated labels. */
const CaAclPagination = (props: PropsToPagination) => {
  const { t } = useTranslation("caacl");
  const options = props.small
    ? SMALL_PER_PAGE_OPTIONS
    : DEFAULT_PER_PAGE_OPTIONS;
  // keep the current page size selectable (user preference may differ)
  const perPageOptions = Array.from(new Set([...options, props.perPage]))
    .sort((a, b) => a - b)
    .map((value) => ({ title: String(value), value }));

  return (
    <Pagination
      className={props.className}
      itemCount={props.itemCount}
      page={props.page}
      perPage={props.perPage}
      perPageOptions={perPageOptions}
      widgetId={props.widgetId}
      variant={
        props.variant === "bottom"
          ? PaginationVariant.bottom
          : PaginationVariant.top
      }
      isCompact={props.isCompact}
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

export default CaAclPagination;
