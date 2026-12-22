import React from "react";
// PatternFly
import { ToggleGroup, ToggleGroupItem } from "@patternfly/react-core";
// Utils
import {
  IPAParamDefinition,
  getParamProperties,
  updateIpaObject,
} from "src/utils/ipaObjectUtils";

/**
 * This component provides functionality to handle a set of two toggle
 * groups with idempotent logic (i.e., when one option is selected, the other
 * is deselected).
 */

interface ToggleOptions {
  label: string;
  value: string;
}

export interface ToggleOptionProps extends IPAParamDefinition {
  dataCy: string;
  options: ToggleOptions[];
  optionSelected: string;
  setOptionSelected: (value: string) => void;
  className?: string;
  isCompact?: boolean | false;
}

const IpaToggleGroup = (props: ToggleOptionProps) => {
  const { value, required, readOnly } = getParamProperties(props);

  React.useEffect(() => {
    for (const option of props.options) {
      if (option.value === value) {
        props.setOptionSelected(option.label);
        return;
      }
    }
  }, [props.ipaObject]);

  const groupId = React.useId();
  const handleItemClick = (option: ToggleOptions) => {
    if (
      props.optionSelected !== option.label &&
      props.ipaObject &&
      props.onChange
    ) {
      props.setOptionSelected(option.label);
      updateIpaObject(
        props.ipaObject,
        props.onChange,
        option.value,
        props.name
      );
    }
  };

  return (
    <ToggleGroup isCompact={props.isCompact} className={props.className}>
      {props.options.map((option, index) => (
        <ToggleGroupItem
          data-cy={props.dataCy + "-" + option.value}
          key={option.label}
          text={option.label}
          buttonId={groupId + "-" + index}
          isSelected={props.optionSelected === option.label}
          onChange={() => handleItemClick(option)}
          isDisabled={readOnly || false}
          required={required || false}
        />
      ))}
    </ToggleGroup>
  );
};

export default IpaToggleGroup;
