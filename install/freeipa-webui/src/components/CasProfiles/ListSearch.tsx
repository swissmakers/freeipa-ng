import React from "react";
// Router
import { useSearchParams } from "react-router";
// Layouts
import SearchInputLayout from "src/components/layouts/SearchInputLayout";
// i18n
import { useTranslation } from "src/i18n";

interface ListSearchProps {
  ariaLabel: string;
  /** Reload the list: the same search was submitted again. */
  onResubmit: () => void;
}

/**
 * Search field of a list page (`search` URL parameter, back to page 1 on
 * search). Like the legacy search facets, submitting the same text again
 * runs the search again (the list may have changed on the server).
 */
const ListSearch = (props: ListSearchProps) => {
  const { t } = useTranslation("cas-profiles");
  const [params, setParams] = useSearchParams();
  const searchValue = params.get("search") || "";

  const onSubmit = (value: string) => {
    if (value === searchValue) props.onResubmit();
    setParams(
      (current) => {
        if (value !== "") {
          current.set("search", value);
        } else {
          current.delete("search");
        }
        current.delete("p");
        return current;
      },
      { replace: true }
    );
  };

  return (
    <SearchInputLayout
      dataCy="search"
      name="search"
      ariaLabel={props.ariaLabel}
      placeholder={t("common:actions.search")}
      searchValueData={{ searchValue, onSubmit }}
    />
  );
};

export default ListSearch;
