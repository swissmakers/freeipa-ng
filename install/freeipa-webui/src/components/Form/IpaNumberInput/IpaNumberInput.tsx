import React from "react";
import { NumberField } from "../NumberInput";
import {
  getParamProperties,
  IPAParamDefinition,
} from "src/utils/ipaObjectUtils";

export interface IPAParamDefinitionNumberInput extends IPAParamDefinition {
  dataCy: string;
  id?: string;
  className?: string;
  numCharsShown?: number;
  minValue?: number;
  maxValue?: number;
  isDisabled?: boolean;
}

const bound = (value?: number | string) => {
  const number = Number(value);
  return value != null && value !== "" && Number.isFinite(number)
    ? number
    : undefined;
};

const IpaNumberInput = (props: IPAParamDefinitionNumberInput) => {
  const { readOnly, value, onChange, paramMetadata } =
    getParamProperties(props);

  const numberValue =
    value === "" || value === null || value === undefined
      ? ""
      : parseInt(value.toString(), 10);

  const isDisabled =
    props.isDisabled !== undefined ? props.isDisabled : readOnly;

  const generatedId = React.useId();
  return (
    <NumberField
      id={props.id ?? generatedId}
      name={props.name}
      dataCy={props.dataCy}
      value={numberValue}
      setValue={onChange}
      minValue={props.minValue ?? bound(paramMetadata.minvalue)}
      maxValue={props.maxValue ?? bound(paramMetadata.maxvalue)}
      numCharsShown={props.numCharsShown}
      isDisabled={isDisabled}
      className={props.className}
    />
  );
};

export default IpaNumberInput;
