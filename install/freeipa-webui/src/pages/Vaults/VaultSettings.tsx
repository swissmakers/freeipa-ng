import React from "react";
// PatternFly
import {
  Button,
  Content,
  Dropdown,
  DropdownItem,
  DropdownList,
  Form,
  FormGroup,
  HelperText,
  HelperTextItem,
  MenuToggle,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
import { EllipsisVIcon } from "@patternfly/react-icons";
// React Router
import { Link, useNavigate } from "react-router";
// Layouts
import TabLayout from "src/components/layouts/TabLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
// Modals
import DeleteVaultsModal from "src/components/modals/VaultModals/DeleteVaultsModal";
import ChangeVaultKeyModal from "src/components/modals/VaultModals/ChangeVaultKeyModal";
// Components
import { describeVaultError } from "src/components/Vaults/vaultErrors";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// Hooks
import { VaultEditable } from "src/hooks/useVaultSettingsData";
// RPC
import { useVaultModMutation } from "src/services/rpcVaults";
// Utils
import {
  containerOwnerName,
  isVaultAttrWritable,
  SCOPE_PATHNAME,
  scopeOfContainer,
  Vault,
  VaultContainer,
  vaultContainerPath,
} from "src/utils/vaultUtils";

interface PropsToVaultSettings {
  vault: Vault;
  container: VaultContainer;
  edited: VaultEditable;
  onEditedChange: (edited: VaultEditable) => void;
  isModified: boolean;
  isFetching: boolean;
  onRefresh: () => void;
  onRevert: () => void;
}

/**
 * Settings of a vault (legacy details facet): name, container, description
 * (vault_mod_internal), type, salt and public key. Salt and public key are
 * only changed together with the secret (Change password / key pair).
 */
const VaultSettings = (props: PropsToVaultSettings) => {
  const { t } = useTranslation("vaults");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [modVault] = useVaultModMutation();

  const [isSaving, setIsSaving] = React.useState(false);
  const [isKebabOpen, setIsKebabOpen] = React.useState(false);
  const [showDelete, setShowDelete] = React.useState(false);
  const [showChangeKey, setShowChangeKey] = React.useState(false);

  const { vault, container } = props;
  const rights = vault.attributelevelrights;
  const canEditDescription = isVaultAttrWritable(rights, "description");
  const canChangeKey =
    vault.ipavaulttype !== "standard" &&
    isVaultAttrWritable(
      rights,
      vault.ipavaulttype === "symmetric" ? "ipavaultsalt" : "ipavaultpublickey"
    );

  const onSave = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!props.isModified) return;
    setIsSaving(true);
    modVault({
      cn: vault.cn,
      container,
      description: props.edited.description,
    })
      .unwrap()
      .then(() => {
        dispatch(
          addAlert({
            name: "save-vault-success",
            title: t("settings.saved", { name: vault.cn }),
            variant: "success",
          })
        );
        props.onRefresh();
      })
      .catch((error) =>
        dispatch(
          addAlert({
            name: "save-vault-error",
            title: describeVaultError(error),
            variant: "danger",
          })
        )
      )
      .finally(() => setIsSaving(false));
  };

  const containerText =
    container.kind === "own"
      ? t("containerLabel.own")
      : container.kind === "shared"
        ? t("containerLabel.shared")
        : t(`containerLabel.${container.kind}`, {
            name: containerOwnerName(container),
          });

  const kebabItems = [
    ...(vault.ipavaulttype !== "standard"
      ? [
          <DropdownItem
            key="change-key"
            data-cy="vault-tab-settings-kebab-change-key"
            isDisabled={!canChangeKey}
            onClick={() => setShowChangeKey(true)}
          >
            {t(
              vault.ipavaulttype === "symmetric"
                ? "changeKey.passwordAction"
                : "changeKey.keyAction"
            )}
          </DropdownItem>,
        ]
      : []),
    <DropdownItem
      key="container"
      data-cy="vault-tab-settings-kebab-container"
      onClick={() => navigate(vaultContainerPath(container))}
    >
      {t("list.containerAction")}
    </DropdownItem>,
    <DropdownItem
      key="delete"
      data-cy="vault-tab-settings-kebab-delete"
      onClick={() => setShowDelete(true)}
    >
      {t("common:actions.delete")}
    </DropdownItem>,
  ];

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy="vault-tab-settings-button-refresh"
          onClick={props.onRefresh}
          isDisabled={props.isFetching}
        >
          {t("common:actions.refresh")}
        </Button>
      ),
    },
    {
      key: 1,
      element: (
        <Button
          variant="secondary"
          data-cy="vault-tab-settings-button-revert"
          onClick={props.onRevert}
          isDisabled={!props.isModified || isSaving}
        >
          {t("common:actions.revert")}
        </Button>
      ),
    },
    {
      key: 2,
      element: (
        <Button
          variant="primary"
          data-cy="vault-tab-settings-button-save"
          type="submit"
          form="vault-settings-form"
          isDisabled={!props.isModified || isSaving || props.isFetching}
          isLoading={isSaving}
        >
          {t("common:actions.save")}
        </Button>
      ),
    },
    {
      key: 3,
      element: (
        <Dropdown
          data-cy="vault-tab-settings-kebab-dropdown"
          isOpen={isKebabOpen}
          onOpenChange={setIsKebabOpen}
          onSelect={() => setIsKebabOpen(false)}
          popperProps={{ preventOverflow: true, direction: "up" }}
          toggle={(toggleRef) => (
            <MenuToggle
              ref={toggleRef}
              data-cy="vault-tab-settings-kebab"
              variant="plain"
              aria-label={t("list.moreActions")}
              isExpanded={isKebabOpen}
              onClick={() => setIsKebabOpen(!isKebabOpen)}
              icon={<EllipsisVIcon />}
            />
          )}
        >
          <DropdownList>{kebabItems}</DropdownList>
        </Dropdown>
      ),
    },
  ];

  return (
    <TabLayout id="vault-settings-page" toolbarItems={toolbarItems}>
      <Form
        id="vault-settings-form"
        isHorizontal
        className="pf-v6-u-mt-sm pf-v6-u-mb-lg pf-v6-u-mr-md"
        onSubmit={onSave}
      >
        <FormGroup label={t("fields.cn")} fieldId="vault-settings-cn">
          <TextInput
            id="vault-settings-cn"
            data-cy="vault-tab-settings-textbox-cn"
            value={vault.cn}
            readOnlyVariant="plain"
          />
        </FormGroup>
        <FormGroup
          label={t("fields.container")}
          fieldId="vault-settings-container"
        >
          <Content
            component="p"
            id="vault-settings-container"
            data-cy="vault-tab-settings-container"
          >
            <Link to={vaultContainerPath(container)}>{containerText}</Link>
          </Content>
        </FormGroup>
        <FormGroup
          label={t("fields.description")}
          fieldId="vault-settings-description"
        >
          <TextArea
            id="vault-settings-description"
            data-cy="vault-tab-settings-textarea-description"
            value={props.edited.description}
            onChange={(_event, value) =>
              props.onEditedChange({ ...props.edited, description: value })
            }
            readOnlyVariant={canEditDescription ? undefined : "plain"}
            autoResize
          />
        </FormGroup>
        <FormGroup label={t("fields.type")} fieldId="vault-settings-type">
          <TextInput
            id="vault-settings-type"
            data-cy="vault-tab-settings-textbox-type"
            value={t(`types.${vault.ipavaulttype}`)}
            readOnlyVariant="plain"
          />
        </FormGroup>
        {vault.ipavaulttype === "symmetric" && (
          <FormGroup label={t("fields.salt")} fieldId="vault-settings-salt">
            <TextInput
              id="vault-settings-salt"
              data-cy="vault-tab-settings-textbox-salt"
              value={vault.ipavaultsalt || t("common:labels.none")}
              readOnlyVariant="plain"
              className="pf-v6-u-font-family-monospace"
            />
            <HelperText>
              <HelperTextItem>{t("settings.saltHint")}</HelperTextItem>
            </HelperText>
          </FormGroup>
        )}
        {vault.ipavaulttype === "asymmetric" && (
          <FormGroup
            label={t("fields.publicKey")}
            fieldId="vault-settings-public-key"
          >
            <TextArea
              id="vault-settings-public-key"
              data-cy="vault-tab-settings-textarea-public-key"
              value={vault.ipavaultpublickey || t("common:labels.none")}
              readOnlyVariant="plain"
              className="pf-v6-u-font-family-monospace"
              autoResize
            />
            <HelperText>
              <HelperTextItem>{t("settings.publicKeyHint")}</HelperTextItem>
            </HelperText>
          </FormGroup>
        )}
      </Form>
      <DeleteVaultsModal
        isOpen={showDelete}
        onClose={() => setShowDelete(false)}
        vaults={[{ cn: vault.cn, container }]}
        onDeleted={(deleted) => {
          if (deleted.length > 0) {
            navigate("/" + SCOPE_PATHNAME[scopeOfContainer(container)]);
          }
        }}
      />
      {vault.ipavaulttype !== "standard" && (
        <ChangeVaultKeyModal
          isOpen={showChangeKey}
          onClose={() => setShowChangeKey(false)}
          vault={vault}
          container={container}
          onChanged={props.onRefresh}
        />
      )}
    </TabLayout>
  );
};

export default VaultSettings;
