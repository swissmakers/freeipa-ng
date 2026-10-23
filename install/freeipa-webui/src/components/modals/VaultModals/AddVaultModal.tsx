import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Flex,
  HelperText,
  HelperTextItem,
  Radio,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
// Layouts
import ModalWithFormLayout, {
  Field,
} from "src/components/layouts/ModalWithFormLayout";
// Components
import VaultPrincipalInput from "src/components/Vaults/VaultPrincipalInput";
import VaultKeyInput from "src/components/Vaults/VaultKeyInput";
import { describeVaultError } from "src/components/Vaults/vaultErrors";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// Hooks
import useVaultTransfer from "src/hooks/useVaultTransfer";
// RPC
import { useVaultAddMutation } from "src/services/rpcVaults";
// Utils
import {
  VAULT_NAME_PATTERN,
  VAULT_TYPES,
  VaultContainer,
  VaultScope,
  VaultType,
} from "src/utils/vaultUtils";
import { base64Encode } from "src/utils/vaultCrypto";
import {
  archiveVaultSecret,
  newVaultSalt,
  validateVaultPublicKey,
} from "src/utils/vaultTransfer";

type ContainerKind = "user" | "service" | "shared";

interface PropsToAddVaultModal {
  isOpen: boolean;
  onClose: () => void;
  title: string;
  onRefresh: () => void;
  /** Search page the dialog was opened from (preselects the container). */
  scope: VaultScope;
  /** Self-service users cannot choose the container type (legacy). */
  isSelfService: boolean;
}

const defaultContainerKind = (scope: VaultScope): ContainerKind =>
  scope === "service" ? "service" : scope === "shared" ? "shared" : "user";

/**
 * Add a user, service or shared vault of any type (vault_add_internal),
 * like `ipa vault-add`: symmetric vaults get a random salt, asymmetric ones
 * a validated public key, and an empty secret is archived so the password
 * or key is set from the start.
 */
const AddVaultModal = (props: PropsToAddVaultModal) => {
  const { t } = useTranslation("vaults");
  const dispatch = useAppDispatch();
  const [addVault] = useVaultAddMutation();
  const { forVault } = useVaultTransfer();

  const [containerKind, setContainerKind] = React.useState<ContainerKind>(() =>
    defaultContainerKind(props.scope)
  );
  const [username, setUsername] = React.useState("");
  const [service, setService] = React.useState("");
  const [cn, setCn] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [type, setType] = React.useState<VaultType>("standard");
  const [password, setPassword] = React.useState("");
  const [passwordVerify, setPasswordVerify] = React.useState("");
  const [publicKey, setPublicKey] = React.useState("");
  const [publicKeyError, setPublicKeyError] = React.useState("");
  const [isAdding, setIsAdding] = React.useState(false);

  const clearFields = () => {
    // next time the dialog opens with the container of the page again
    setContainerKind(defaultContainerKind(props.scope));
    setUsername("");
    setService("");
    setCn("");
    setDescription("");
    setType("standard");
    setPassword("");
    setPasswordVerify("");
    setPublicKey("");
    setPublicKeyError("");
  };

  const cleanAndClose = () => {
    clearFields();
    props.onClose();
  };

  const nameInvalid = cn !== "" && !VAULT_NAME_PATTERN.test(cn);
  const passwordMismatch =
    type === "symmetric" &&
    passwordVerify !== "" &&
    password !== passwordVerify;
  const missingRequired =
    cn === "" ||
    (containerKind === "service" && service.trim() === "") ||
    (type === "symmetric" &&
      (password === "" || password !== passwordVerify)) ||
    (type === "asymmetric" && publicKey.trim() === "");
  const isAddDisabled = isAdding || nameInvalid || missingRequired;

  const showUsername = !(props.isSelfService && props.scope === "my");

  const container = (): VaultContainer => {
    if (containerKind === "shared") return { kind: "shared" };
    if (containerKind === "service") {
      return { kind: "service", service: service.trim() };
    }
    return username.trim()
      ? { kind: "user", username: username.trim() }
      : { kind: "own" };
  };

  const onAdd = async () => {
    if (isAddDisabled) return;
    setIsAdding(true);
    try {
      if (type === "asymmetric") {
        try {
          await validateVaultPublicKey(publicKey);
        } catch (error) {
          setPublicKeyError(describeVaultError(error));
          return;
        }
      }
      const target = container();
      const salt = type === "symmetric" ? newVaultSalt() : undefined;
      try {
        await addVault({
          cn,
          container: target,
          description: description || undefined,
          ipavaulttype: type,
          ipavaultsalt: salt ? base64Encode(salt) : undefined,
          ipavaultpublickey: type === "asymmetric" ? publicKey : undefined,
        }).unwrap();
      } catch (error) {
        dispatch(
          addAlert({
            name: "add-vault-error",
            title: describeVaultError(error),
            variant: "danger",
          })
        );
        return;
      }

      // like `ipa vault-add`: archive an empty secret right away
      try {
        await archiveVaultSecret(
          forVault(cn, target),
          {
            type,
            salt,
            publicKeyPem: type === "asymmetric" ? publicKey : undefined,
          },
          new Uint8Array(0),
          { password },
          { verifyPassword: false }
        );
      } catch (error) {
        dispatch(
          addAlert({
            name: "add-vault-archive-warning",
            title: t("add.initialArchiveFailed", {
              error: describeVaultError(error),
            }),
            variant: "warning",
          })
        );
      }

      dispatch(
        addAlert({
          name: "add-vault-success",
          title: t("add.success", { name: cn }),
          variant: "success",
        })
      );
      cleanAndClose();
      props.onRefresh();
    } finally {
      setIsAdding(false);
    }
  };

  const fields: Field[] = [
    {
      id: "modal-form-container",
      name: t("fields.containerType"),
      pfComponent: (
        <Flex role="radiogroup" aria-label={t("fields.containerType")}>
          {(["user", "service", "shared"] as ContainerKind[]).map((kind) => (
            <Radio
              key={kind}
              id={"modal-radio-container-" + kind}
              name="container"
              data-cy={"modal-radio-container-" + kind}
              label={t(`containerKinds.${kind}`)}
              isChecked={containerKind === kind}
              isDisabled={props.isSelfService}
              onChange={() => setContainerKind(kind)}
            />
          ))}
        </Flex>
      ),
    },
  ];
  if (containerKind === "user" && showUsername) {
    fields.push({
      id: "modal-form-username",
      name: t("fields.username"),
      pfComponent: (
        <>
          <VaultPrincipalInput
            id="modal-form-username"
            dataCy="modal-textbox-username"
            kind="user"
            value={username}
            onChange={setUsername}
            ariaLabel={t("fields.username")}
          />
          <HelperText>
            <HelperTextItem>{t("add.usernameHint")}</HelperTextItem>
          </HelperText>
        </>
      ),
    });
  }
  if (containerKind === "service") {
    fields.push({
      id: "modal-form-service",
      name: t("fields.service"),
      fieldRequired: true,
      pfComponent: (
        <VaultPrincipalInput
          id="modal-form-service"
          dataCy="modal-textbox-service"
          kind="service"
          value={service}
          onChange={setService}
          ariaLabel={t("fields.service")}
        />
      ),
    });
  }
  fields.push(
    {
      id: "modal-form-vault-name",
      name: t("fields.cn"),
      fieldRequired: true,
      pfComponent: (
        <>
          <TextInput
            id="modal-form-vault-name"
            data-cy="modal-textbox-vault-name"
            name="cn"
            value={cn}
            onChange={(_event, value) => setCn(value)}
            validated={nameInvalid ? "error" : "default"}
            aria-invalid={nameInvalid}
            isRequired
          />
          {nameInvalid && (
            <HelperText>
              <HelperTextItem variant="error">
                {t("add.nameInvalid")}
              </HelperTextItem>
            </HelperText>
          )}
        </>
      ),
    },
    {
      id: "modal-form-description",
      name: t("fields.description"),
      pfComponent: (
        <TextArea
          id="modal-form-description"
          data-cy="modal-textbox-description"
          name="description"
          value={description}
          onChange={(_event, value) => setDescription(value)}
          autoResize
        />
      ),
    },
    {
      id: "modal-form-type",
      name: t("fields.type"),
      pfComponent: (
        <Flex role="radiogroup" aria-label={t("fields.type")}>
          {VAULT_TYPES.map((vaultType) => (
            <Radio
              key={vaultType}
              id={"modal-radio-type-" + vaultType}
              name="ipavaulttype"
              data-cy={"modal-radio-type-" + vaultType}
              label={t(`types.${vaultType}`)}
              isChecked={type === vaultType}
              onChange={() => setType(vaultType)}
            />
          ))}
        </Flex>
      ),
    }
  );
  if (type === "symmetric") {
    fields.push(
      {
        id: "modal-form-password",
        name: t("fields.password"),
        fieldRequired: true,
        pfComponent: (
          <TextInput
            id="modal-form-password"
            data-cy="modal-textbox-password"
            type="password"
            autoComplete="new-password"
            value={password}
            onChange={(_event, value) => setPassword(value)}
            isRequired
          />
        ),
      },
      {
        id: "modal-form-password-verify",
        name: t("fields.passwordVerify"),
        fieldRequired: true,
        pfComponent: (
          <>
            <TextInput
              id="modal-form-password-verify"
              data-cy="modal-textbox-password-verify"
              type="password"
              autoComplete="new-password"
              value={passwordVerify}
              onChange={(_event, value) => setPasswordVerify(value)}
              validated={passwordMismatch ? "error" : "default"}
              isRequired
            />
            {passwordMismatch && (
              <HelperText>
                <HelperTextItem variant="error">
                  {t("errors.passwordMismatch")}
                </HelperTextItem>
              </HelperText>
            )}
          </>
        ),
      }
    );
  }
  if (type === "asymmetric") {
    fields.push({
      id: "modal-form-public-key",
      name: t("fields.publicKey"),
      fieldRequired: true,
      pfComponent: (
        <>
          <VaultKeyInput
            id="modal-form-public-key"
            dataCy="modal-textarea-public-key"
            value={publicKey}
            onChange={(value) => {
              setPublicKey(value);
              setPublicKeyError("");
            }}
            ariaLabel={t("fields.publicKey")}
            validated={publicKeyError ? "error" : "default"}
          />
          {publicKeyError && (
            <HelperText>
              <HelperTextItem variant="error">{publicKeyError}</HelperTextItem>
            </HelperText>
          )}
        </>
      ),
    });
  }
  fields.push({
    id: "modal-form-type-info",
    pfComponent: (
      <Alert
        variant="info"
        isInline
        isPlain
        title={t(`add.typeInfo.${type}`)}
        data-cy="add-vault-type-info"
      />
    ),
  });

  const actions = [
    <Button
      key="add"
      data-cy="modal-button-add"
      type="submit"
      form="add-vault-modal-form"
      isDisabled={isAddDisabled}
      isLoading={isAdding}
    >
      {t("common:actions.add")}
    </Button>,
    <Button
      key="cancel"
      data-cy="modal-button-cancel"
      variant="link"
      onClick={cleanAndClose}
    >
      {t("common:actions.cancel")}
    </Button>,
  ];

  return (
    <ModalWithFormLayout
      dataCy="add-vault-modal"
      variantType="medium"
      modalPosition="top"
      offPosition="76px"
      title={props.title}
      formId="add-vault-modal-form"
      fields={fields}
      show={props.isOpen}
      onSubmit={() => void onAdd()}
      onClose={cleanAndClose}
      actions={actions}
    />
  );
};

export default AddVaultModal;
