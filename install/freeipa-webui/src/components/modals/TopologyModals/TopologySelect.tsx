import React from "react";
// PatternFly
import {
  MenuToggle,
  MenuToggleElement,
  Select,
  SelectList,
  SelectOption,
} from "@patternfly/react-core";

interface TopologySelectOption {
  value: string;
  label: string;
}

interface TopologySelectProps {
  /** Id of the toggle (use it as `fieldId` of the FormGroup label). */
  id: string;
  /** data-cy: `<dataCy>-toggle` and `<dataCy>-<value>` for the options. */
  dataCy: string;
  value: string;
  options: TopologySelectOption[];
  placeholder: string;
  /** Shown as disabled option when there are no options. */
  noOptionsText: string;
  onChange: (value: string) => void;
  isDisabled?: boolean;
  validated?: "default" | "error";
}

/**
 * Single select (PatternFly Select) for the topology dialogs, with a
 * placeholder and the data-cy conventions of the common Cypress steps.
 */
const TopologySelect = (props: TopologySelectProps) => {
  const [isOpen, setIsOpen] = React.useState(false);
  const selected = props.options.find((o) => o.value === props.value);

  const toggle = (toggleRef: React.Ref<MenuToggleElement>) => (
    <MenuToggle
      ref={toggleRef}
      id={props.id}
      data-cy={props.dataCy + "-toggle"}
      onClick={() => setIsOpen(!isOpen)}
      isExpanded={isOpen}
      isDisabled={props.isDisabled}
      status={props.validated === "error" ? "danger" : undefined}
      isFullWidth
    >
      {selected ? selected.label : props.placeholder}
    </MenuToggle>
  );

  return (
    <Select
      data-cy={props.dataCy}
      isOpen={isOpen}
      selected={props.value}
      onSelect={(_event, value) => {
        props.onChange(String(value));
        setIsOpen(false);
      }}
      onOpenChange={(open) => setIsOpen(open)}
      toggle={toggle}
      shouldFocusToggleOnSelect
      isScrollable
    >
      <SelectList>
        {props.options.length === 0 ? (
          <SelectOption isDisabled value="" data-cy={props.dataCy + "-none"}>
            {props.noOptionsText}
          </SelectOption>
        ) : (
          props.options.map((option) => (
            <SelectOption
              key={option.value}
              value={option.value}
              data-cy={props.dataCy + "-" + option.value}
            >
              {option.label}
            </SelectOption>
          ))
        )}
      </SelectList>
    </Select>
  );
};

export default TopologySelect;
