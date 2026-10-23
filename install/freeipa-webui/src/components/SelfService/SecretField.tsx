import React from "react";
// PatternFly
import {
  Button,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  InputGroup,
  InputGroupItem,
  TextInput,
} from "@patternfly/react-core";
import { EyeIcon, EyeSlashIcon } from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToSecretField {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  dataCy: string;
  isRequired?: boolean;
  /** Error shown below the field (marks it invalid). */
  error?: string;
  /** Help text shown below the field when there is no error. */
  helperText?: string;
  autoComplete?: string;
  /** One-time passwords are not hidden by default and use a numeric keypad. */
  isOtp?: boolean;
}

/**
 * Password (or OTP) field of the self-service dialogs: labelled input with
 * a show/hide button and helper/error text linked via aria-describedby.
 */
const SecretField = (props: PropsToSecretField) => {
  const { t } = useTranslation("self-service");
  const [hidden, setHidden] = React.useState(!props.isOtp);
  const helperId = props.id + "-helper";
  const helper = props.error ?? props.helperText;

  return (
    <FormGroup
      label={props.label}
      fieldId={props.id}
      isRequired={props.isRequired}
    >
      <InputGroup>
        <InputGroupItem isFill>
          <TextInput
            id={props.id}
            name={props.id}
            data-cy={props.dataCy}
            type={hidden ? "password" : "text"}
            value={props.value}
            onChange={(_event, value) => props.onChange(value)}
            isRequired={props.isRequired}
            validated={props.error ? "error" : "default"}
            autoComplete={props.autoComplete}
            inputMode={props.isOtp ? "numeric" : undefined}
            aria-describedby={helper ? helperId : undefined}
          />
        </InputGroupItem>
        <InputGroupItem>
          <Button
            variant="control"
            data-cy={props.dataCy + "-reveal-button"}
            aria-label={
              hidden
                ? t("password.show", { field: props.label })
                : t("password.hide", { field: props.label })
            }
            aria-pressed={!hidden}
            onClick={() => setHidden(!hidden)}
          >
            {hidden ? <EyeIcon /> : <EyeSlashIcon />}
          </Button>
        </InputGroupItem>
      </InputGroup>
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

export default SecretField;
