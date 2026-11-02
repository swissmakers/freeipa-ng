import React from "react";
// PatternFly
import {
  Button,
  Content,
  Flex,
  FlexItem,
  Form,
  FormGroup,
  Label,
  List,
  ListItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
  TextArea,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
import { KeyIcon } from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";

interface SshPublicKeysFieldProps {
  /** DOM id prefix. */
  id: string;
  /** Keys shown (edited list). */
  keys: string[];
  /** Keys as saved on the server. */
  savedKeys: string[];
  /** `sshpubkeyfp` of the saved keys (same order). */
  fingerprints: string[];
  onChange: (keys: string[]) => void;
  readOnly: boolean;
  dataCy: string;
}

/** "ssh-ed25519 AAAA... comment" -> "ssh-ed25519 ... comment" */
const keySummary = (key: string) => {
  const parts = key.trim().split(/\s+/);
  return [parts[0], parts.slice(2).join(" ")].filter((p) => p).join(" ");
};

/**
 * SSH public keys of an entry (legacy `sshkeys` widget): the keys are shown
 * by fingerprint, can be shown in full, removed and added. Changes are part
 * of the form and are saved with it (`ipasshpubkey`).
 */
const SshPublicKeysField = (props: SshPublicKeysFieldProps) => {
  const { t } = useTranslation("idoverrides-radius-idranges");
  const [modal, setModal] = React.useState<
    { mode: "add" } | { mode: "show"; index: number } | undefined
  >();
  const [newKey, setNewKey] = React.useState("");

  // FormGroup role="group" labels the group with "<fieldId>-legend"
  const labelId = props.id + "-legend";

  const fingerprintOf = (key: string) => {
    const index = props.savedKeys.indexOf(key);
    return index >= 0 ? props.fingerprints[index] : undefined;
  };

  const openAdd = () => {
    setNewKey("");
    setModal({ mode: "add" });
  };

  const onAdd = (event?: React.FormEvent) => {
    // the modal is portalled, but React events still bubble to the
    // settings form around this component
    event?.preventDefault();
    event?.stopPropagation();
    const key = newKey.trim();
    if (key === "") return;
    // the same key twice would be one value on the server
    if (!props.keys.includes(key)) props.onChange([...props.keys, key]);
    setModal(undefined);
  };

  const onRemove = (index: number) => {
    props.onChange(props.keys.filter((_key, i) => i !== index));
  };

  const shownKey = modal?.mode === "show" ? props.keys[modal.index] : "";

  return (
    <FormGroup label={t("sshKeys.label")} fieldId={props.id} role="group">
      <div id={props.id} data-cy={props.dataCy}>
        {props.keys.length === 0 && (
          <Content component="small" data-cy={props.dataCy + "-empty"}>
            {t("sshKeys.empty")}
          </Content>
        )}
        <List isPlain aria-labelledby={labelId}>
          {props.keys.map((key, index) => {
            const fingerprint = fingerprintOf(key);
            return (
              <ListItem key={key} data-cy={props.dataCy + "-key-" + index}>
                <Flex
                  alignItems={{ default: "alignItemsCenter" }}
                  spaceItems={{ default: "spaceItemsSm" }}
                >
                  <FlexItem>
                    <KeyIcon className="pf-v6-u-mr-xs" />
                    <span className="pf-v6-u-font-family-monospace">
                      {fingerprint ?? keySummary(key)}
                    </span>
                  </FlexItem>
                  {fingerprint === undefined && (
                    <FlexItem>
                      <Label color="blue" isCompact>
                        {t("sshKeys.notSaved")}
                      </Label>
                    </FlexItem>
                  )}
                  <FlexItem>
                    <Button
                      variant="secondary"
                      size="sm"
                      data-cy={props.dataCy + "-button-show-" + index}
                      aria-label={t("sshKeys.showKeyLabel", {
                        index: index + 1,
                      })}
                      onClick={() => setModal({ mode: "show", index })}
                    >
                      {t("sshKeys.show")}
                    </Button>
                  </FlexItem>
                  <FlexItem>
                    <Button
                      variant="secondary"
                      size="sm"
                      data-cy={props.dataCy + "-button-remove-" + index}
                      aria-label={t("sshKeys.removeKeyLabel", {
                        index: index + 1,
                      })}
                      isDisabled={props.readOnly}
                      onClick={() => onRemove(index)}
                    >
                      {t("sshKeys.remove")}
                    </Button>
                  </FlexItem>
                </Flex>
              </ListItem>
            );
          })}
        </List>
        <Button
          variant="secondary"
          size="sm"
          className="pf-v6-u-mt-sm"
          data-cy={props.dataCy + "-button-add"}
          isDisabled={props.readOnly}
          onClick={openAdd}
        >
          {t("sshKeys.add")}
        </Button>
      </div>
      <Modal
        variant="medium"
        isOpen={modal !== undefined}
        onClose={() => setModal(undefined)}
        aria-labelledby={props.id + "-modal-title"}
        data-cy="ssh-public-key-modal"
      >
        <ModalHeader
          title={
            modal?.mode === "add" ? t("sshKeys.addTitle") : t("sshKeys.title")
          }
          labelId={props.id + "-modal-title"}
        />
        <ModalBody>
          <Form id={props.id + "-modal-form"} onSubmit={onAdd}>
            <FormGroup
              label={t("sshKeys.keyLabel")}
              fieldId={props.id + "-modal-textarea"}
              isRequired={modal?.mode === "add"}
            >
              <TextArea
                id={props.id + "-modal-textarea"}
                data-cy="modal-textbox-ssh-public-key"
                value={modal?.mode === "add" ? newKey : shownKey}
                onChange={(_event, value) => setNewKey(value)}
                readOnlyVariant={modal?.mode === "show" ? "default" : undefined}
                resizeOrientation="vertical"
                rows={8}
              />
            </FormGroup>
          </Form>
        </ModalBody>
        <ModalFooter>
          {modal?.mode === "add" && (
            <Button
              data-cy="modal-button-set"
              variant="primary"
              type="submit"
              form={props.id + "-modal-form"}
              isDisabled={newKey.trim() === ""}
            >
              {t("sshKeys.set")}
            </Button>
          )}
          <Button
            data-cy={
              modal?.mode === "add"
                ? "modal-button-cancel"
                : "modal-button-close"
            }
            variant="link"
            onClick={() => setModal(undefined)}
          >
            {modal?.mode === "add"
              ? t("common:actions.cancel")
              : t("common:actions.close")}
          </Button>
        </ModalFooter>
      </Modal>
    </FormGroup>
  );
};

export default SshPublicKeysField;
