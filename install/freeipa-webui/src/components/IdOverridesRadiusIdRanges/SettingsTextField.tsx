import React from "react";
// PatternFly
import {
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  TextArea,
  TextInput,
} from "@patternfly/react-core";

interface SettingsTextFieldProps {
  /** DOM id of the input (the label points to it). */
  id: string;
  label: string;
  value: string;
  onChange?: (value: string) => void;
  /** Shown as plain text (no write right, primary key, ...). */
  readOnly?: boolean;
  multiline?: boolean;
  isRequired?: boolean;
  /** Validation message; marks the input as invalid. */
  error?: string;
  helperText?: string;
  inputMode?: "numeric" | "text";
  dataCy: string;
}

/**
 * Labelled text input (or text area) of a settings form. Read-only values
 * use the plain read-only variant; validation errors and helper texts are
 * linked to the input with aria-describedby.
 */
const SettingsTextField = (props: SettingsTextFieldProps) => {
  const helperId = props.id + "-helper";
  const helper = props.error ?? props.helperText;
  const describedBy = helper ? helperId : undefined;
  const validated = props.error ? "error" : "default";
  const isRequired = props.isRequired && !props.readOnly;

  return (
    <FormGroup label={props.label} fieldId={props.id} isRequired={isRequired}>
      {props.multiline ? (
        <TextArea
          id={props.id}
          name={props.id}
          data-cy={props.dataCy}
          value={props.value}
          onChange={(_event, value) => props.onChange?.(value)}
          readOnlyVariant={props.readOnly ? "plain" : undefined}
          isRequired={isRequired}
          validated={validated}
          aria-describedby={describedBy}
          autoResize
        />
      ) : (
        <TextInput
          id={props.id}
          name={props.id}
          data-cy={props.dataCy}
          type="text"
          inputMode={props.inputMode}
          value={props.value}
          onChange={(_event, value) => props.onChange?.(value)}
          readOnlyVariant={props.readOnly ? "plain" : undefined}
          isRequired={isRequired}
          validated={validated}
          aria-describedby={describedBy}
        />
      )}
      {helper && (
        <FormHelperText>
          <HelperText id={helperId}>
            <HelperTextItem variant={props.error ? "error" : "default"}>
              {helper}
            </HelperTextItem>
          </HelperText>
        </FormHelperText>
      )}
    </FormGroup>
  );
};

export default SettingsTextField;
