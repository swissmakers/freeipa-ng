import React from "react";
import { useTranslation } from "src/i18n";
import { SelectOptionProps } from "@patternfly/react-core";
import {
  IPAParamDefinition,
  getParamProperties,
  toArray,
  getValue,
} from "src/utils/ipaObjectUtils";
import { TypeAheadWithCheckbox } from "src/components/TypeAheadWithCheckbox";

interface IPAParamDefinitionTypeAheadWithCheckbox extends IPAParamDefinition {
  dataCy: string;
  id: string;
  options: SelectOptionProps[];
}

const IpaTypeAheadWithCheckbox = (
  props: IPAParamDefinitionTypeAheadWithCheckbox
) => {
  const { t } = useTranslation();
  const propName = props.propertyName || props.name;
  const { readOnly, value } = getParamProperties(props);

  // getParamProperties returns value: "" when metadata is missing,
  // so fall back to reading directly from ipaObject for array fields
  const rawValue = value !== "" ? value : getValue(props.ipaObject, propName);

  const selectedValues = React.useMemo(() => {
    return toArray(rawValue) as string[];
  }, [rawValue]);

  // Merge static options with any currently-selected values that are
  // not present in the predefined list (e.g., attrs added via CLI)
  const mergedOptions = React.useMemo(() => {
    const knownValues = new Set(props.options.map((opt) => opt.value));
    const extraOptions: SelectOptionProps[] = selectedValues
      .filter((val) => !knownValues.has(val))
      .map((val) => ({
        value: val,
        children: val,
        "data-cy": `${props.dataCy}-${val}`,
      }));
    return [...props.options, ...extraOptions];
  }, [props.options, selectedValues, props.dataCy]);

  if (readOnly) {
    return (
      <div className="ipa-value" data-cy={props.dataCy} id={props.id}>
        {selectedValues.join(", ") || t("labels.none")}
      </div>
    );
  }

  const setSelected = (selected: string[]) => {
    if (props.onChange) {
      props.onChange({ ...props.ipaObject, [propName]: selected });
    }
  };

  return (
    <TypeAheadWithCheckbox
      id={props.id}
      dataCy={props.dataCy}
      options={mergedOptions}
      selected={selectedValues}
      setSelected={setSelected}
    />
  );
};

export default IpaTypeAheadWithCheckbox;
