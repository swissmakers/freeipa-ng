import React from "react";
// PatternFly
import { Button } from "@patternfly/react-core";
import { UploadIcon } from "@patternfly/react-icons";

interface PropsToVaultFileButton {
  /** data-cy of the button; the hidden file input gets `<dataCy>-input`. */
  dataCy: string;
  label: string;
  onFile: (file: File) => void;
  accept?: string;
  isDisabled?: boolean;
}

/** Button that opens the browser's file chooser (file stays local). */
const VaultFileButton = (props: PropsToVaultFileButton) => {
  const inputRef = React.useRef<HTMLInputElement>(null);

  return (
    <>
      <Button
        variant="secondary"
        size="sm"
        icon={<UploadIcon />}
        data-cy={props.dataCy}
        isDisabled={props.isDisabled}
        onClick={() => inputRef.current?.click()}
      >
        {props.label}
      </Button>
      <input
        ref={inputRef}
        type="file"
        hidden
        accept={props.accept}
        data-cy={props.dataCy + "-input"}
        aria-label={props.label}
        onChange={(event) => {
          const file = event.target.files?.[0];
          if (file) props.onFile(file);
          // allow choosing the same file again
          event.target.value = "";
        }}
      />
    </>
  );
};

export default VaultFileButton;
