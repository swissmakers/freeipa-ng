import React from "react";
// PatternFly
import {
  Button,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
  TextInput,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// i18n
import { useTranslation } from "src/i18n";

interface ChangeSecretModalProps {
  isOpen: boolean;
  title: string;
  /** Save the new secret; resolves to an error message or undefined. */
  onSubmit: (secret: string) => Promise<string | undefined>;
  onClose: () => void;
  dataCy: string;
}

/**
 * New secret with confirmation (legacy password dialog of the RADIUS
 * server details facet, `ipatokenradiussecret`).
 */
const ChangeSecretModal = (props: ChangeSecretModalProps) => {
  const { t } = useTranslation("idoverrides-radius-idranges");
  const [secret, setSecret] = React.useState("");
  const [verify, setVerify] = React.useState("");
  const [error, setError] = React.useState<string | undefined>();
  const [isSaving, setIsSaving] = React.useState(false);

  // Start empty every time the dialog opens
  const [wasOpen, setWasOpen] = React.useState(props.isOpen);
  if (props.isOpen !== wasOpen) {
    setWasOpen(props.isOpen);
    if (props.isOpen) {
      setSecret("");
      setVerify("");
      setError(undefined);
    }
  }

  const mismatch = verify !== "" && secret !== verify;
  const canSave = secret !== "" && secret === verify && !isSaving;

  const onSubmit = (event?: React.FormEvent) => {
    event?.preventDefault();
    event?.stopPropagation();
    if (!canSave) return;
    setIsSaving(true);
    props.onSubmit(secret).then((message) => {
      setIsSaving(false);
      if (message !== undefined) {
        setError(message);
      } else {
        props.onClose();
      }
    });
  };

  const formId = props.dataCy + "-form";

  return (
    <Modal
      variant="small"
      isOpen={props.isOpen}
      onClose={props.onClose}
      aria-labelledby={props.dataCy + "-title"}
      data-cy={props.dataCy}
    >
      <ModalHeader title={props.title} labelId={props.dataCy + "-title"} />
      <ModalBody>
        <Form id={formId} onSubmit={onSubmit}>
          <FormGroup
            label={t("secret.newSecret")}
            fieldId={props.dataCy + "-secret"}
            isRequired
          >
            <TextInput
              id={props.dataCy + "-secret"}
              data-cy="modal-textbox-secret"
              type="password"
              autoComplete="new-password"
              value={secret}
              onChange={(_event, value) => {
                setSecret(value);
                setError(undefined);
              }}
              isRequired
            />
          </FormGroup>
          <FormGroup
            label={t("secret.verifySecret")}
            fieldId={props.dataCy + "-verify"}
            isRequired
          >
            <TextInput
              id={props.dataCy + "-verify"}
              data-cy="modal-textbox-secret-verify"
              type="password"
              autoComplete="new-password"
              value={verify}
              onChange={(_event, value) => {
                setVerify(value);
                setError(undefined);
              }}
              validated={mismatch ? "error" : "default"}
              aria-describedby={props.dataCy + "-verify-helper"}
              isRequired
            />
            {(mismatch || error) && (
              <FormHelperText>
                <HelperText id={props.dataCy + "-verify-helper"}>
                  <HelperTextItem variant="error">
                    {mismatch ? t("secret.mismatch") : error}
                  </HelperTextItem>
                </HelperText>
              </FormHelperText>
            )}
          </FormGroup>
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-save"
          variant="primary"
          type="submit"
          form={formId}
          isDisabled={!canSave}
          isLoading={isSaving}
          spinnerAriaValueText={t("shared.saving")}
        >
          {t("common:actions.save")}
        </Button>
        <Button
          data-cy="modal-button-cancel"
          variant="link"
          onClick={props.onClose}
          isDisabled={isSaving}
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default ChangeSecretModal;
