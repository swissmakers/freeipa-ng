import React from "react";
// PatternFly
import {
  Alert,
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
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
import { domainLevelChanged } from "src/store/Global/global-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useDomainLevelSetMutation } from "src/services/rpcTopologyServers";
import { describeError } from "src/services/rpcErrors";

interface SetDomainLevelModalProps {
  currentLevel: number;
  /** Highest level all servers support, if known. */
  maxSupported?: number;
  onClose: () => void;
}

/**
 * Set the domain level (legacy `domainlevel_set` action). The server
 * refuses to lower the level or to raise it above what every server
 * supports. Mount it only while open.
 */
const SetDomainLevelModal = (props: SetDomainLevelModalProps) => {
  const { t } = useTranslation("topology-servers");
  const dispatch = useAppDispatch();
  const [setLevel, { isLoading }] = useDomainLevelSetMutation();

  const initial =
    props.maxSupported !== undefined && props.maxSupported > props.currentLevel
      ? props.currentLevel + 1
      : props.currentLevel;
  const [value, setValue] = React.useState(String(initial));
  const [error, setError] = React.useState<string | undefined>();

  const isValid = /^\d+$/.test(value);
  // setting the current level again is refused by the server (EmptyModlist)
  const isCurrent = isValid && Number(value) === props.currentLevel;

  const onSubmit = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!isValid || isCurrent) return;
    setError(undefined);
    setLevel(Number(value)).then((response) => {
      if ("error" in response) {
        setError(describeError(response.error));
        return;
      }
      // keep the level of the initial data (legacy IPA.domain_level) current
      dispatch(domainLevelChanged(response.data));
      dispatch(
        addAlert({
          name: "domain-level-set-success",
          title: t("domainLevel.setSuccess", { level: response.data }),
          variant: "success",
        })
      );
      props.onClose();
    });
  };

  return (
    <Modal
      variant="small"
      isOpen
      onClose={props.onClose}
      aria-labelledby="domain-level-modal-title"
      data-cy="domain-level-modal"
    >
      <ModalHeader
        title={t("domainLevel.set")}
        labelId="domain-level-modal-title"
      />
      <ModalBody>
        <Form id="domain-level-form" onSubmit={onSubmit}>
          <FormGroup
            label={t("domainLevel.level")}
            fieldId="domain-level-value"
            isRequired
          >
            <TextInput
              id="domain-level-value"
              data-cy="domain-level-modal-textbox-level"
              type="number"
              min={0}
              value={value}
              validated={isValid ? "default" : "error"}
              onChange={(_e, newValue) => setValue(newValue)}
              isRequired
            />
            <FormHelperText>
              <HelperText>
                <HelperTextItem variant={isValid ? "default" : "error"}>
                  {isCurrent
                    ? t("domainLevel.isCurrent")
                    : isValid
                      ? props.maxSupported !== undefined
                        ? t("domainLevel.helpRange", {
                            current: props.currentLevel,
                            max: props.maxSupported,
                          })
                        : t("domainLevel.help")
                      : t("domainLevel.invalid")}
                </HelperTextItem>
              </HelperText>
            </FormHelperText>
          </FormGroup>
          {error && (
            <Alert
              variant="danger"
              isInline
              title={t("domainLevel.setFailed")}
              data-cy="domain-level-modal-error"
            >
              {error}
            </Alert>
          )}
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          variant="primary"
          type="submit"
          form="domain-level-form"
          data-cy="modal-button-set"
          isLoading={isLoading}
          isDisabled={!isValid || isCurrent || isLoading}
        >
          {t("domainLevel.setButton")}
        </Button>
        <Button
          variant="link"
          onClick={props.onClose}
          data-cy="modal-button-cancel"
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default SetDomainLevelModal;
