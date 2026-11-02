import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Content,
  Flex,
  FlexItem,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
  TextArea,
  ValidatedOptions,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
import { PlusCircleIcon } from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  usePasskeyAddMutation,
  usePasskeyRemoveMutation,
} from "src/services/rpcMiscConfig";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  isValidPasskeyMapping,
  parsePasskey,
  stringList,
} from "src/utils/miscConfigUtils";

interface PasskeyMappingsProps {
  uid: string;
  /** `ipapasskey` of the user entry. */
  passkeys: unknown;
  from: "active-users" | "stage-users" | "preserved-users";
  /** The user may not change `ipapasskey` (attribute level rights). */
  isReadOnly?: boolean;
  dataCy: string;
}

/**
 * Passkey mappings of a user or stage user (legacy
 * `passkey_multivalued` widget): each mapping is shown by its credential ID
 * ("(discoverable)" or "(server-side)"), added with `*_add_passkey` and
 * removed with `*_remove_passkey`. Preserved users are read-only (the
 * server does not modify them).
 */
const PasskeyMappings = (props: PasskeyMappingsProps) => {
  const { t } = useTranslation("misc-config");
  const dispatch = useAppDispatch();
  const stage = props.from === "stage-users";
  const isReadOnly = props.isReadOnly || props.from === "preserved-users";
  const passkeys = stringList(props.passkeys);

  const [addPasskey, addState] = usePasskeyAddMutation();
  const [removePasskey, removeState] = usePasskeyRemoveMutation();

  const [isAddOpen, setIsAddOpen] = React.useState(false);
  const [newMapping, setNewMapping] = React.useState("");
  const [addError, setAddError] = React.useState<string | null>(null);
  const [toRemove, setToRemove] = React.useState<string | null>(null);

  const label = (mapping: string) => {
    const parsed = parsePasskey(mapping);
    if (!parsed) return mapping;
    return parsed.discoverable
      ? t("passkeys.discoverable", { id: parsed.id })
      : t("passkeys.serverSide", { id: parsed.id });
  };

  const trimmed = newMapping.trim();
  const isInvalid = trimmed !== "" && !isValidPasskeyMapping(trimmed);

  const closeAdd = () => {
    setIsAddOpen(false);
    setNewMapping("");
    setAddError(null);
  };

  const onAdd = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (trimmed === "" || isInvalid) return;
    setAddError(null);
    addPasskey({ uid: props.uid, passkeys: [trimmed], stage })
      .unwrap()
      .then(() => {
        dispatch(
          addAlert({
            name: "passkey-add-success",
            title: t("passkeys.added", { uid: props.uid }),
            variant: "success",
          })
        );
        closeAdd();
      })
      .catch((error) => setAddError(describeError(error)));
  };

  const onRemove = () => {
    if (toRemove === null) return;
    removePasskey({ uid: props.uid, passkeys: [toRemove], stage })
      .unwrap()
      .then(() =>
        dispatch(
          addAlert({
            name: "passkey-remove-success",
            title: t("passkeys.removed", { uid: props.uid }),
            variant: "success",
          })
        )
      )
      .catch((error) =>
        dispatch(
          addAlert({
            name: "passkey-remove-error",
            title: describeError(error),
            variant: "danger",
          })
        )
      )
      .finally(() => setToRemove(null));
  };

  return (
    <div data-cy={props.dataCy}>
      {passkeys.length === 0 && (
        <span
          className="pf-v6-u-text-color-subtle"
          data-cy={props.dataCy + "-empty"}
        >
          {t("passkeys.empty")}
        </span>
      )}
      <Flex direction={{ default: "column" }} gap={{ default: "gapXs" }}>
        {passkeys.map((mapping, idx) => (
          <Flex
            key={mapping}
            alignItems={{ default: "alignItemsCenter" }}
            flexWrap={{ default: "nowrap" }}
            data-cy={props.dataCy + "-item-" + idx}
          >
            <FlexItem flex={{ default: "flex_1" }} style={{ minWidth: 0 }}>
              <span
                title={label(mapping)}
                style={{
                  display: "block",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
              >
                {label(mapping)}
              </span>
            </FlexItem>
            {!isReadOnly && (
              <FlexItem>
                <Button
                  variant="secondary"
                  size="sm"
                  data-cy={props.dataCy + "-button-remove-" + idx}
                  aria-label={t("passkeys.remove", {
                    id: parsePasskey(mapping)?.id ?? mapping,
                  })}
                  onClick={() => setToRemove(mapping)}
                >
                  {t("common:actions.remove")}
                </Button>
              </FlexItem>
            )}
          </Flex>
        ))}
      </Flex>
      {!isReadOnly && (
        <Button
          variant="link"
          isInline
          className="pf-v6-u-mt-sm"
          icon={<PlusCircleIcon />}
          data-cy={props.dataCy + "-button-add"}
          onClick={() => setIsAddOpen(true)}
        >
          {t("passkeys.add")}
        </Button>
      )}
      <Modal
        variant="medium"
        isOpen={isAddOpen}
        onClose={closeAdd}
        data-cy="add-passkey-modal"
        aria-labelledby="add-passkey-modal-title"
      >
        <ModalHeader
          title={t("passkeys.addTitle")}
          labelId="add-passkey-modal-title"
        />
        <ModalBody>
          {addError && (
            <Alert
              isInline
              variant="danger"
              title={addError}
              className="pf-v6-u-mb-md"
              data-cy="add-passkey-modal-error"
            />
          )}
          <Form id="add-passkey-form" onSubmit={onAdd}>
            <FormGroup
              label={t("passkeys.mapping")}
              fieldId="add-passkey-mapping"
              isRequired
            >
              <TextArea
                id="add-passkey-mapping"
                data-cy="add-passkey-modal-textarea-passkey"
                value={newMapping}
                onChange={(_event, value) => setNewMapping(value)}
                rows={6}
                resizeOrientation="vertical"
                isRequired
                validated={
                  isInvalid ? ValidatedOptions.error : ValidatedOptions.default
                }
                aria-describedby="add-passkey-mapping-help"
              />
              <FormHelperText>
                <HelperText id="add-passkey-mapping-help">
                  <HelperTextItem variant={isInvalid ? "error" : "default"}>
                    {isInvalid
                      ? t("passkeys.mappingInvalid")
                      : t("passkeys.mappingHelp")}
                  </HelperTextItem>
                </HelperText>
              </FormHelperText>
            </FormGroup>
          </Form>
        </ModalBody>
        <ModalFooter>
          <Button
            variant="primary"
            type="submit"
            form="add-passkey-form"
            data-cy="modal-button-add"
            isDisabled={trimmed === "" || isInvalid || addState.isLoading}
            isLoading={addState.isLoading}
          >
            {t("common:actions.add")}
          </Button>
          <Button
            variant="link"
            data-cy="modal-button-cancel"
            onClick={closeAdd}
          >
            {t("common:actions.cancel")}
          </Button>
        </ModalFooter>
      </Modal>
      <Modal
        variant="small"
        isOpen={toRemove !== null}
        onClose={() => setToRemove(null)}
        data-cy="remove-passkey-modal"
        aria-labelledby="remove-passkey-modal-title"
      >
        <ModalHeader
          title={t("passkeys.removeTitle")}
          labelId="remove-passkey-modal-title"
        />
        <ModalBody>
          <Content component="p" style={{ overflowWrap: "anywhere" }}>
            {t("passkeys.removeMessage", {
              passkey: toRemove ? label(toRemove) : "",
            })}
          </Content>
        </ModalBody>
        <ModalFooter>
          <Button
            variant="danger"
            data-cy="modal-button-remove"
            isLoading={removeState.isLoading}
            isDisabled={removeState.isLoading}
            onClick={onRemove}
          >
            {t("common:actions.remove")}
          </Button>
          <Button
            variant="link"
            data-cy="modal-button-cancel"
            onClick={() => setToRemove(null)}
          >
            {t("common:actions.cancel")}
          </Button>
        </ModalFooter>
      </Modal>
    </div>
  );
};

export default PasskeyMappings;
