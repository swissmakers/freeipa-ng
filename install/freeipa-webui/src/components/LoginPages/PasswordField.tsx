import React from "react";
// PatternFly
import {
  Button,
  InputGroup,
  InputGroupItem,
  TextInput,
} from "@patternfly/react-core";
import { EyeIcon, EyeSlashIcon } from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";

interface PasswordFieldProps {
  id: string;
  /** `data-cy` of the input; the reveal button gets `<dataCy>-reveal-button`. */
  dataCy: string;
  value: string;
  onChange: (value: string) => void;
  name?: string;
  autoComplete?: string;
  isRequired?: boolean;
  isDisabled?: boolean;
  validated?: "default" | "error";
  placeholder?: string;
  /** id of the helper text that describes the field. */
  describedBy?: string;
}

/**
 * Password input with a translated show/hide toggle (used by the login,
 * password reset, OTP sync and migration pages).
 */
const PasswordField = React.forwardRef<HTMLInputElement, PasswordFieldProps>(
  (
    {
      id,
      dataCy,
      value,
      onChange,
      name,
      autoComplete,
      isRequired,
      isDisabled,
      validated = "default",
      placeholder,
      describedBy,
    },
    ref
  ) => {
    const { t } = useTranslation("login-pages");
    const [hidden, setHidden] = React.useState(true);
    return (
      <InputGroup>
        <InputGroupItem isFill>
          <TextInput
            ref={ref}
            id={id}
            name={name ?? id}
            data-cy={dataCy}
            type={hidden ? "password" : "text"}
            value={value}
            onChange={(_event, newValue) => onChange(newValue)}
            autoComplete={autoComplete}
            isRequired={isRequired}
            isDisabled={isDisabled}
            validated={validated}
            placeholder={placeholder}
            aria-describedby={describedBy}
          />
        </InputGroupItem>
        <InputGroupItem>
          <Button
            variant="control"
            data-cy={`${dataCy}-reveal-button`}
            aria-label={
              hidden ? t("fields.showPassword") : t("fields.hidePassword")
            }
            aria-controls={id}
            aria-pressed={!hidden}
            isDisabled={isDisabled}
            onClick={() => setHidden(!hidden)}
            icon={hidden ? <EyeIcon /> : <EyeSlashIcon />}
          />
        </InputGroupItem>
      </InputGroup>
    );
  }
);
PasswordField.displayName = "PasswordField";

export default PasswordField;
