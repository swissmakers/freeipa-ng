import React from "react";
// PatternFly
import {
  Divider,
  MenuSearch,
  MenuSearchInput,
  MenuToggle,
  MenuToggleElement,
  SearchInput,
  Select,
  SelectList,
  SelectOption,
  Spinner,
} from "@patternfly/react-core";
// Hooks
import useSearchSizeLimit from "src/hooks/useSearchSizeLimit";
// RPC
import { useLazySelinuxSearchNamesQuery } from "src/services/rpcSelinuxUserMaps";
import { describeError } from "src/services/rpcErrors";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToHbacRuleSelect {
  id: string;
  dataCy: string;
  value: string;
  onChange: (value: string) => void;
  isDisabled?: boolean;
}

/**
 * HBAC rule of a SELinux user map (`seealso`, legacy `entity_select` of
 * `hbacrule`): searchable list of HBAC rules plus "no HBAC rule".
 */
const HbacRuleSelect = (props: PropsToHbacRuleSelect) => {
  const { t } = useTranslation("automount-selinux");
  const searchLimit = useSearchSizeLimit();
  const [search, searchState] = useLazySelinuxSearchNamesQuery();

  const [isOpen, setIsOpen] = React.useState(false);
  const [filter, setFilter] = React.useState("");
  const [names, setNames] = React.useState<string[]>([]);
  const [error, setError] = React.useState("");

  const runSearch = React.useCallback(
    (criteria: string) => {
      setError("");
      search({
        type: "hbacrule",
        criteria,
        sizelimit: searchLimit.sizeLimit,
      })
        .unwrap()
        .then((result) => setNames(result.names))
        .catch((e) => {
          setNames([]);
          setError(describeError(e));
        });
    },
    [search, searchLimit.sizeLimit]
  );

  // Search while typing (debounced) and when the menu opens
  React.useEffect(() => {
    if (!isOpen) return;
    const timer = window.setTimeout(() => runSearch(filter), 300);
    return () => window.clearTimeout(timer);
  }, [isOpen, filter, runSearch]);

  const onSelect = (
    _event: React.MouseEvent | undefined,
    selection: string | number | undefined
  ) => {
    props.onChange(String(selection ?? ""));
    setIsOpen(false);
    setFilter("");
  };

  const options = names.filter((name) => name !== props.value);

  return (
    <Select
      data-cy={props.dataCy + "-menu"}
      id={props.id + "-select"}
      isOpen={isOpen}
      selected={props.value}
      onSelect={onSelect}
      onOpenChange={setIsOpen}
      isScrollable
      toggle={(toggleRef: React.Ref<MenuToggleElement>) => (
        <MenuToggle
          ref={toggleRef}
          id={props.id}
          data-cy={props.dataCy}
          onClick={() => setIsOpen(!isOpen)}
          isExpanded={isOpen}
          isDisabled={props.isDisabled}
          isFullWidth
        >
          {props.value || t("selinux.fields.seealsoNone")}
        </MenuToggle>
      )}
    >
      <MenuSearch>
        <MenuSearchInput>
          <SearchInput
            data-cy={props.dataCy + "-search"}
            aria-label={t("selinux.fields.seealsoSearch")}
            placeholder={t("selinux.fields.seealsoSearch")}
            value={filter}
            onChange={(_event, value) => setFilter(value)}
            onSearch={(_event, value) => runSearch(value)}
            onClear={() => setFilter("")}
          />
        </MenuSearchInput>
      </MenuSearch>
      <Divider />
      <SelectList aria-label={t("selinux.fields.seealso")}>
        <SelectOption value="" data-cy={props.dataCy + "-option-none"}>
          {t("selinux.fields.seealsoNone")}
        </SelectOption>
        {searchState.isFetching && (
          <SelectOption
            isDisabled
            value="__loading__"
            data-cy={props.dataCy + "-loading"}
          >
            <Spinner size="sm" aria-label={t("common:labels.loading")} />
          </SelectOption>
        )}
        {error && (
          <SelectOption
            isDisabled
            value="__error__"
            data-cy={props.dataCy + "-error"}
          >
            {error}
          </SelectOption>
        )}
        {options.map((name) => (
          <SelectOption
            key={name}
            value={name}
            data-cy={props.dataCy + "-option-" + name}
          >
            {name}
          </SelectOption>
        ))}
      </SelectList>
    </Select>
  );
};

export default HbacRuleSelect;
