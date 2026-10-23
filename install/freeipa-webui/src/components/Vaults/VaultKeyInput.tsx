import React from "react";
// PatternFly
import {
  Flex,
  FlexItem,
  HelperText,
  HelperTextItem,
  TextArea,
} from "@patternfly/react-core";
// i18n
import { useTranslation } from "src/i18n";
// Components
import VaultFileButton from "./VaultFileButton";

/** PEM files are small; refuse anything that is obviously not a key. */
const MAX_KEY_FILE_SIZE = 64 * 1024;

interface PropsToVaultKeyInput {
  id: string;
  dataCy: string;
  value: string;
  onChange: (value: string) => void;
  ariaLabel: string;
  /** Private key: extra hint that it stays in the browser. */
  isPrivate?: boolean;
  isDisabled?: boolean;
  validated?: "default" | "error";
}

/** PEM key: paste it or load it from a local file. */
const VaultKeyInput = (props: PropsToVaultKeyInput) => {
  const { t } = useTranslation("vaults");
  const [fileError, setFileError] = React.useState("");

  const onFile = (file: File) => {
    if (file.size > MAX_KEY_FILE_SIZE) {
      setFileError(t("keyInput.fileTooLarge"));
      return;
    }
    setFileError("");
    file
      .text()
      .then((text) => props.onChange(text))
      .catch(() => setFileError(t("keyInput.fileReadFailed")));
  };

  return (
    <Flex
      direction={{ default: "column" }}
      spaceItems={{ default: "spaceItemsSm" }}
    >
      <FlexItem>
        <TextArea
          id={props.id}
          data-cy={props.dataCy}
          value={props.value}
          onChange={(_event, value) => props.onChange(value)}
          aria-label={props.ariaLabel}
          placeholder={
            props.isPrivate
              ? "-----BEGIN PRIVATE KEY-----"
              : "-----BEGIN PUBLIC KEY-----"
          }
          rows={6}
          resizeOrientation="vertical"
          spellCheck={false}
          autoComplete="off"
          className="pf-v6-u-font-family-monospace"
          isDisabled={props.isDisabled}
          validated={props.validated}
        />
      </FlexItem>
      <FlexItem>
        <VaultFileButton
          dataCy={props.dataCy + "-file"}
          label={t("keyInput.loadFile")}
          accept=".pem,.key,.pub,.txt,application/x-pem-file"
          onFile={onFile}
          isDisabled={props.isDisabled}
        />
      </FlexItem>
      {(fileError || props.isPrivate) && (
        <FlexItem>
          <HelperText>
            {fileError && (
              <HelperTextItem variant="error">{fileError}</HelperTextItem>
            )}
            {props.isPrivate && (
              <HelperTextItem>{t("keyInput.privateHint")}</HelperTextItem>
            )}
          </HelperText>
        </FlexItem>
      )}
    </Flex>
  );
};

export default VaultKeyInput;
