import React from "react";
// PatternFly
import { NumberInput } from "@patternfly/react-core";

interface NumberSelectorProps {
  dataCy: string;
  id: string;
  name: string;
  value: number | "";
  setValue: (value: number | "") => void;
  className?: string;
  numCharsShown?: number;
  minValue?: number;
  maxValue?: number;
  isDisabled?: boolean;
}

export const NumberField = (props: NumberSelectorProps) => {
  const clamp = (value: number) =>
    Math.max(
      props.minValue ?? -Infinity,
      Math.min(value, props.maxValue ?? Infinity)
    );

  const step = (delta: number) =>
    props.setValue(clamp(Number(props.value || 0) + delta));

  const onChangeHandler = (event: React.FormEvent<HTMLInputElement>) => {
    const { value, valueAsNumber } = event.currentTarget;
    props.setValue(value === "" ? "" : clamp(valueAsNumber));
  };

  return (
    <NumberInput
      id={props.id + "-group"}
      name={props.name}
      value={props.value}
      onMinus={() => step(-1)}
      onChange={onChangeHandler}
      min={props.minValue}
      max={props.maxValue}
      onPlus={() => step(1)}
      aria-label={props.name}
      inputName={props.name}
      inputAriaLabel="number input"
      minusBtnAriaLabel="minus"
      plusBtnAriaLabel="plus"
      isDisabled={props.isDisabled || false}
      widthChars={props.numCharsShown || 1}
      className={props.className || ""}
      inputProps={{ id: props.id, "data-cy": props.dataCy }}
    />
  );
};

const NumberSelector = (props: NumberSelectorProps) => (
  <NumberField {...props} dataCy={props.dataCy + "-input"} />
);

export default NumberSelector;
