import React from "react";
// PatternFly
import {
  FileUpload,
  FormHelperText,
  HelperText,
  HelperTextItem,
  TextArea,
} from "@patternfly/react-core";
// i18n
import { useTranslation } from "src/i18n";

interface ProfileConfigEditorProps {
  /** id of the text area (FormGroup fieldId). */
  id: string;
  /** e.g. "modal" -> `modal-textbox-profile-config`. */
  dataCyPrefix: string;
  value: string;
  onChange: (text: string) => void;
  isReadOnly?: boolean;
  isRequired?: boolean;
  /** Message of the server when it rejected the configuration. */
  errorText?: string;
  helperText?: string;
  rows?: number;
}

/**
 * Raw certificate profile configuration: a monospace text editor that also
 * accepts a file (browse or drag and drop). The text is not interpreted by
 * the UI, the server validates it on import/save (the format depends on
 * the CA backend).
 */
const ProfileConfigEditor = (props: ProfileConfigEditorProps) => {
  const { t } = useTranslation("cas-profiles");
  const [filename, setFilename] = React.useState("");
  const [isReading, setIsReading] = React.useState(false);
  const [readError, setReadError] = React.useState(false);

  const helperId = `${props.id}-helper`;
  const errorText = readError
    ? t("profile.editor.readFailed")
    : props.errorText;

  return (
    <>
      <FileUpload
        id={`${props.id}-upload`}
        data-cy={`${props.dataCyPrefix}-file-upload-profile-config`}
        type="text"
        value={props.value}
        filename={filename}
        filenamePlaceholder={t("profile.editor.filenamePlaceholder")}
        filenameAriaLabel={
          filename
            ? t("profile.editor.filenameAria")
            : t("profile.editor.filenamePlaceholder")
        }
        browseButtonText={t("profile.editor.browse")}
        clearButtonText={t("profile.editor.clear")}
        isDisabled={props.isReadOnly}
        isLoading={isReading}
        spinnerAriaValueText={t("common:labels.loading")}
        hideDefaultPreview
        onFileInputChange={(_event, file) => {
          setReadError(false);
          setFilename(file.name);
        }}
        onReadStarted={() => setIsReading(true)}
        onReadFinished={() => setIsReading(false)}
        onReadFailed={() => setReadError(true)}
        onDataChange={(_event, data) => props.onChange(data)}
        onClearClick={() => {
          setFilename("");
          setReadError(false);
          props.onChange("");
        }}
      >
        <TextArea
          id={props.id}
          data-cy={`${props.dataCyPrefix}-textbox-profile-config`}
          className="pf-v6-u-font-family-monospace"
          value={props.value}
          onChange={(_event, value) => props.onChange(value)}
          aria-label={t("profile.fields.config")}
          aria-describedby={helperId}
          isRequired={props.isRequired}
          readOnlyVariant={props.isReadOnly ? "default" : undefined}
          validated={errorText ? "error" : "default"}
          resizeOrientation="vertical"
          rows={props.rows ?? 16}
          spellCheck={false}
          autoComplete="off"
        />
      </FileUpload>
      <FormHelperText>
        <HelperText id={helperId}>
          {errorText ? (
            <HelperTextItem
              variant="error"
              data-cy={`${props.dataCyPrefix}-helper-profile-config-error`}
            >
              {errorText}
            </HelperTextItem>
          ) : (
            <HelperTextItem>
              {props.helperText ?? t("profile.editor.help")}
            </HelperTextItem>
          )}
        </HelperText>
      </FormHelperText>
    </>
  );
};

export default ProfileConfigEditor;
