import React from "react";
// PatternFly
import {
  Pagination,
  PaginationTitles,
  PaginationVariant,
} from "@patternfly/react-core";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToAreaPagination {
  widgetId: string;
  itemCount: number;
  page: number;
  perPage: number;
  onChange: (page: number, perPage: number) => void;
  perPageOptions?: number[];
  isCompact?: boolean;
  variant?: "top" | "bottom";
}

/** PatternFly pagination with translated titles and labels. */
const AreaPagination = (props: PropsToAreaPagination) => {
  const { t } = useTranslation("automount-selinux");

  const titles: PaginationTitles = {
    items: "",
    page: "",
    pages: "",
    itemsPerPage: t("pagination.itemsPerPage"),
    perPageSuffix: t("pagination.perPageSuffix"),
    ofWord: t("pagination.ofWord"),
    optionsToggleAriaLabel: t("pagination.itemsPerPage"),
    currPageAriaLabel: t("pagination.currentPage"),
    paginationAriaLabel: t("pagination.label"),
    toFirstPageAriaLabel: t("pagination.toFirstPage"),
    toPreviousPageAriaLabel: t("pagination.toPreviousPage"),
    toNextPageAriaLabel: t("pagination.toNextPage"),
    toLastPageAriaLabel: t("pagination.toLastPage"),
  };

  const options = props.perPageOptions ?? [10, 20, 50, 100];

  return (
    <Pagination
      widgetId={props.widgetId}
      itemCount={props.itemCount}
      page={props.page}
      perPage={props.perPage}
      perPageOptions={options.map((value) => ({
        title: String(value),
        value,
      }))}
      onSetPage={(_event, page) => props.onChange(page, props.perPage)}
      onPerPageSelect={(_event, perPage) => props.onChange(1, perPage)}
      isCompact={props.isCompact}
      variant={
        props.variant === "bottom"
          ? PaginationVariant.bottom
          : PaginationVariant.top
      }
      titles={titles}
    />
  );
};

export default AreaPagination;
