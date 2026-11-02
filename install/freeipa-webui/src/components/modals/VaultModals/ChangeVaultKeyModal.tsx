import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Checkbox,
  Form,
  FormGroup,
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
// Components
import VaultKeyInput from "src/components/Vaults/VaultKeyInput";
import { describeVaultError } from "src/components/Vaults/vaultErrors";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// Hooks
import useVaultTransfer from "src/hooks/useVaultTransfer";
// Utils
import { Vault, VaultContainer, vaultCryptoInfo } from "src/utils/vaultUtils";
import { changeVaultKey } from "src/utils/vaultTransfer";

interface PropsToChangeVaultKeyModal {
  isOpen: boolean;
  onClose: () => void;
  vault: Vault;
  container: VaultContainer;
  onChanged: () => void;
}

/**
 * Change the password of a symmetric vault or the key pair of an
 * asymmetric vault (`ipa vault-mod --change-password` /
 * `--public-key-file`): the secret is retrieved with the current
 * credentials and archived again with the new ones (new salt). This
 * replaces the raw salt/public key editing of the legacy UI, which made
 * the stored secret unreadable.
 */
const ChangeVaultKeyModal = (props: PropsToChangeVaultKeyModal) => {
  const { t } = useTranslation("vaults");
  const dispatch = useAppDispatch();
  const { rpc } = useVaultTransfer({
    cn: props.vault.cn,
    container: props.container,
  });
  const isSymmetric = props.vault.ipavaulttype === "symmetric";

  const [discard, setDiscard] = React.useState(false);
  const [oldPassword, setOldPassword] = React.useState("");
  const [newPassword, setNewPassword] = React.useState("");
  const [newPasswordVerify, setNewPasswordVerify] = React.useState("");
  const [privateKey, setPrivateKey] = React.useState("");
  const [publicKey, setPublicKey] = React.useState("");
  const [error, setError] = React.useState("");
  const [isWorking, setIsWorking] = React.useState(false);

  const close = () => {
    setDiscard(false);
    setOldPassword("");
    setNewPassword("");
    setNewPasswordVerify("");
    setPrivateKey("");
    setPublicKey("");
    setError("");
    props.onClose();
  };

  const mismatch =
    newPasswordVerify !== "" && newPassword !== newPasswordVerify;
  const incomplete = isSymmetric
    ? (!discard && oldPassword === "") ||
      newPassword === "" ||
      newPassword !== newPasswordVerify
    : (!discard && privateKey.trim() === "") || publicKey.trim() === "";

  const onChange = () => {
    if (!rpc || incomplete) return;
    setIsWorking(true);
    setError("");
    changeVaultKey(
      rpc,
      vaultCryptoInfo(props.vault),
      isSymmetric
        ? {
            type: "symmetric",
            oldPassword,
            newPassword,
            discard,
          }
        : {
            type: "asymmetric",
            oldPrivateKeyPem: privateKey,
            newPublicKeyPem: publicKey,
            discard,
          }
    )
      .then(() => {
        dispatch(
          addAlert({
            name: "vault-key-changed",
            title: t(
              isSymmetric ? "changeKey.passwordChanged" : "changeKey.keyChanged"
            ),
            variant: "success",
          })
        );
        props.onChanged();
        close();
      })
      .catch((e) => setError(describeVaultError(e)))
      .finally(() => setIsWorking(false));
  };

  const title = t(
    isSymmetric ? "changeKey.passwordTitle" : "changeKey.keyTitle",
    { name: props.vault.cn }
  );

  return (
    <Modal
      data-cy="change-vault-key-modal"
      variant="medium"
      position="top"
      positionOffset="76px"
      isOpen={props.isOpen}
      onClose={close}
      aria-labelledby="change-vault-key-modal-title"
    >
      <ModalHeader title={title} labelId="change-vault-key-modal-title" />
      <ModalBody>
        <Form
          id="change-vault-key-form"
          onSubmit={(event) => {
            event.preventDefault();
            onChange();
          }}
        >
          {error && (
            <Alert
              variant="danger"
              isInline
              title={error}
              data-cy="change-vault-key-error"
            />
          )}
          <FormGroup fieldId="change-vault-key-discard">
            <Checkbox
              id="change-vault-key-discard"
              data-cy="modal-checkbox-discard"
              label={t(
                isSymmetric
                  ? "changeKey.discardPassword"
                  : "changeKey.discardKey"
              )}
              description={t("changeKey.discardHint")}
              isChecked={discard}
              onChange={(_event, checked) => setDiscard(checked)}
            />
          </FormGroup>
          {isSymmetric ? (
            <>
              {!discard && (
                <FormGroup
                  label={t("changeKey.oldPassword")}
                  fieldId="change-vault-key-old-password"
                  isRequired
                >
                  <TextInput
                    id="change-vault-key-old-password"
                    data-cy="modal-textbox-old-password"
                    type="password"
                    autoComplete="current-password"
                    value={oldPassword}
                    onChange={(_event, value) => setOldPassword(value)}
                    isRequired
                  />
                </FormGroup>
              )}
              <FormGroup
                label={t("changeKey.newPassword")}
                fieldId="change-vault-key-new-password"
                isRequired
              >
                <TextInput
                  id="change-vault-key-new-password"
                  data-cy="modal-textbox-new-password"
                  type="password"
                  autoComplete="new-password"
                  value={newPassword}
                  onChange={(_event, value) => setNewPassword(value)}
                  isRequired
                />
              </FormGroup>
              <FormGroup
                label={t("fields.passwordVerify")}
                fieldId="change-vault-key-new-password-verify"
                isRequired
              >
                <TextInput
                  id="change-vault-key-new-password-verify"
                  data-cy="modal-textbox-new-password-verify"
                  type="password"
                  autoComplete="new-password"
                  value={newPasswordVerify}
                  onChange={(_event, value) => setNewPasswordVerify(value)}
                  validated={mismatch ? "error" : "default"}
                  isRequired
                />
                {mismatch && (
                  <HelperText>
                    <HelperTextItem variant="error">
                      {t("errors.passwordMismatch")}
                    </HelperTextItem>
                  </HelperText>
                )}
              </FormGroup>
            </>
          ) : (
            <>
              {!discard && (
                <FormGroup
                  label={t("changeKey.oldPrivateKey")}
                  fieldId="change-vault-key-private-key"
                  isRequired
                >
                  <VaultKeyInput
                    id="change-vault-key-private-key"
                    dataCy="modal-textarea-private-key"
                    value={privateKey}
                    onChange={setPrivateKey}
                    ariaLabel={t("changeKey.oldPrivateKey")}
                    isPrivate
                  />
                </FormGroup>
              )}
              <FormGroup
                label={t("changeKey.newPublicKey")}
                fieldId="change-vault-key-public-key"
                isRequired
              >
                <VaultKeyInput
                  id="change-vault-key-public-key"
                  dataCy="modal-textarea-public-key"
                  value={publicKey}
                  onChange={setPublicKey}
                  ariaLabel={t("changeKey.newPublicKey")}
                />
              </FormGroup>
            </>
          )}
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-change"
          type="submit"
          form="change-vault-key-form"
          isDisabled={incomplete || isWorking}
          isLoading={isWorking}
        >
          {t("changeKey.submit")}
        </Button>
        <Button data-cy="modal-button-cancel" variant="link" onClick={close}>
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default ChangeVaultKeyModal;
