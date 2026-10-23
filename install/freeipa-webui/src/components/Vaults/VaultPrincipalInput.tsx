import React from "react";
// PatternFly
import {
  Button,
  MenuToggle,
  MenuToggleElement,
  Select,
  SelectList,
  SelectOption,
  TextInputGroup,
  TextInputGroupMain,
  TextInputGroupUtilities,
} from "@patternfly/react-core";
import { TimesIcon } from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";
// Hooks
import useSearchSizeLimit from "src/hooks/useSearchSizeLimit";
// RPC
import { useVaultPrincipalSearchQuery } from "src/services/rpcVaults";
// Utils
import { MemberKind } from "src/utils/vaultUtils";

interface PropsToVaultPrincipalInput {
  id: string;
  dataCy: string;
  kind: Extract<MemberKind, "user" | "service">;
  value: string;
  onChange: (value: string) => void;
  ariaLabel: string;
  placeholder?: string;
  isDisabled?: boolean;
}

/**
 * Text input for a user login or service principal with suggestions from
 * the server (`<kind>_find`, configured search size limit). Free text is
 * accepted, so truncated suggestion lists never block the user.
 */
const VaultPrincipalInput = (props: PropsToVaultPrincipalInput) => {
  const { t } = useTranslation("vaults");
  const searchLimit = useSearchSizeLimit();
  const [isOpen, setIsOpen] = React.useState(false);
  const [criteria, setCriteria] = React.useState(props.value);

  // search after typing stopped for a moment
  React.useEffect(() => {
    const timer = setTimeout(() => setCriteria(props.value), 300);
    return () => clearTimeout(timer);
  }, [props.value]);

  const suggestions = useVaultPrincipalSearchQuery(
    { kind: props.kind, criteria, sizeLimit: searchLimit.sizeLimit },
    { skip: !isOpen }
  );
  const options = (suggestions.data ?? []).filter((name) => name);

  const toggle = (toggleRef: React.Ref<MenuToggleElement>) => (
    <MenuToggle
      ref={toggleRef}
      variant="typeahead"
      data-cy={props.dataCy + "-toggle"}
      aria-label={props.ariaLabel}
      onClick={() => setIsOpen(!isOpen)}
      isExpanded={isOpen}
      isDisabled={props.isDisabled}
      isFullWidth
    >
      <TextInputGroup isPlain>
        <TextInputGroupMain
          inputId={props.id}
          value={props.value}
          onClick={() => setIsOpen(true)}
          onChange={(_event, value) => {
            props.onChange(value);
            setIsOpen(true);
          }}
          placeholder={props.placeholder}
          aria-label={props.ariaLabel}
          role="combobox"
          isExpanded={isOpen}
          aria-controls={props.id + "-listbox"}
          inputProps={{ "data-cy": props.dataCy, autoComplete: "off" }}
        />
        {props.value && (
          <TextInputGroupUtilities>
            <Button
              variant="plain"
              data-cy={props.dataCy + "-clear"}
              aria-label={t("principalInput.clear")}
              icon={<TimesIcon />}
              onClick={() => props.onChange("")}
            />
          </TextInputGroupUtilities>
        )}
      </TextInputGroup>
    </MenuToggle>
  );

  return (
    <Select
      id={props.id + "-select"}
      data-cy={props.dataCy + "-select"}
      isOpen={isOpen && !props.isDisabled}
      selected={props.value}
      onSelect={(_event, value) => {
        if (typeof value === "string") props.onChange(value);
        setIsOpen(false);
      }}
      onOpenChange={(open) => setIsOpen(open)}
      toggle={toggle}
      shouldFocusFirstItemOnOpen={false}
    >
      <SelectList id={props.id + "-listbox"}>
        {options.length === 0 ? (
          <SelectOption
            data-cy={props.dataCy + "-no-results"}
            isAriaDisabled
            value=""
          >
            {suggestions.isFetching
              ? t("common:labels.loading")
              : t("principalInput.noResults")}
          </SelectOption>
        ) : (
          options.map((name) => (
            <SelectOption
              key={name}
              value={name}
              data-cy={props.dataCy + "-option-" + name}
            >
              {name}
            </SelectOption>
          ))
        )}
      </SelectList>
    </Select>
  );
};

export default VaultPrincipalInput;
