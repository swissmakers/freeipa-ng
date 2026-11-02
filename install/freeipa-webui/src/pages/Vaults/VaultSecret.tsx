import React from "react";
// PatternFly
import {
  ActionGroup,
  Alert,
  Button,
  Card,
  CardBody,
  CardTitle,
  Content,
  Flex,
  Form,
  FormGroup,
  Grid,
  GridItem,
  HelperText,
  HelperTextItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
  Radio,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// Layouts
import TabLayout from "src/components/layouts/TabLayout";
// Components
import VaultFileButton from "src/components/Vaults/VaultFileButton";
import VaultKeyInput from "src/components/Vaults/VaultKeyInput";
import { describeVaultError } from "src/components/Vaults/vaultErrors";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// Hooks
import useVaultTransfer from "src/hooks/useVaultTransfer";
// Utils
import { Vault, VaultContainer, vaultCryptoInfo } from "src/utils/vaultUtils";
import {
  bytesAsText,
  MAX_VAULT_DATA_SIZE,
  utf8Encode,
} from "src/utils/vaultCrypto";
import {
  archiveVaultSecret,
  isNotFoundError,
  retrieveVaultSecret,
} from "src/utils/vaultTransfer";

interface PropsToVaultSecret {
  vault: Vault;
  container: VaultContainer;
}

const hasWebCrypto = () => globalThis.crypto?.subtle !== undefined;

/** Save bytes as a file (object URL, nothing is uploaded). */
const download = (data: Uint8Array, filename: string) => {
  const url = URL.createObjectURL(
    new Blob([data], { type: "application/octet-stream" })
  );
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
};

/**
 * Archive and retrieve the secret of a vault in the browser (new in
 * freeipa-ng; the legacy UI referred to `ipa vault-archive/-retrieve`).
 * See utils/vaultCrypto.ts for the formats and the security notes.
 */
const VaultSecret = ({ vault, container }: PropsToVaultSecret) => {
  const { t } = useTranslation("vaults");
  const dispatch = useAppDispatch();
  const { rpc } = useVaultTransfer({ cn: vault.cn, container });
  const type = vault.ipavaulttype;
  const cryptoAvailable = hasWebCrypto();

  // Archive
  const [source, setSource] = React.useState<"text" | "file">("text");
  const [text, setText] = React.useState("");
  const [file, setFile] = React.useState<{
    name: string;
    data: Uint8Array;
  } | null>(null);
  const [fileError, setFileError] = React.useState("");
  const [archivePassword, setArchivePassword] = React.useState("");
  const [archiveError, setArchiveError] = React.useState("");
  const [isArchiving, setIsArchiving] = React.useState(false);
  const [showConfirm, setShowConfirm] = React.useState(false);

  // Retrieve
  const [retrievePassword, setRetrievePassword] = React.useState("");
  const [privateKey, setPrivateKey] = React.useState("");
  const [retrieved, setRetrieved] = React.useState<Uint8Array | null>(null);
  const [retrieveError, setRetrieveError] = React.useState("");
  const [isRetrieving, setIsRetrieving] = React.useState(false);

  const archiveData =
    source === "text" ? utf8Encode(text) : (file?.data ?? null);
  const archiveTooLarge =
    archiveData !== null && archiveData.length > MAX_VAULT_DATA_SIZE;
  const canArchive =
    cryptoAvailable &&
    rpc !== undefined &&
    archiveData !== null &&
    !archiveTooLarge &&
    (source === "text" ? text !== "" : file !== null) &&
    (type !== "symmetric" || archivePassword !== "") &&
    !isArchiving;
  const canRetrieve =
    cryptoAvailable &&
    rpc !== undefined &&
    (type !== "symmetric" || retrievePassword !== "") &&
    (type !== "asymmetric" || privateKey.trim() !== "") &&
    !isRetrieving;

  const onFile = (chosen: File) => {
    setFileError("");
    if (chosen.size > MAX_VAULT_DATA_SIZE) {
      setFile(null);
      setFileError(t("crypto.dataTooLarge"));
      return;
    }
    chosen
      .arrayBuffer()
      .then((buffer) =>
        setFile({ name: chosen.name, data: new Uint8Array(buffer) })
      )
      .catch(() => setFileError(t("keyInput.fileReadFailed")));
  };

  const onArchive = () => {
    setShowConfirm(false);
    if (!rpc || archiveData === null) return;
    setIsArchiving(true);
    setArchiveError("");
    archiveVaultSecret(rpc, vaultCryptoInfo(vault), archiveData, {
      password: archivePassword,
    })
      .then(() => {
        dispatch(
          addAlert({
            name: "vault-archive-success",
            title: t("secret.archived", { name: vault.cn }),
            variant: "success",
          })
        );
        setText("");
        setFile(null);
        setArchivePassword("");
        setRetrieved(null);
      })
      .catch((error) => setArchiveError(describeVaultError(error)))
      .finally(() => setIsArchiving(false));
  };

  const onRetrieve = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!rpc || !canRetrieve) return;
    setIsRetrieving(true);
    setRetrieveError("");
    setRetrieved(null);
    retrieveVaultSecret(rpc, vaultCryptoInfo(vault), {
      password: retrievePassword,
      privateKeyPem: privateKey,
    })
      .then((data) => {
        setRetrieved(data);
        // credentials are not kept after use
        setRetrievePassword("");
        setPrivateKey("");
      })
      .catch((error) =>
        setRetrieveError(
          isNotFoundError(error)
            ? t("secret.noData")
            : describeVaultError(error)
        )
      )
      .finally(() => setIsRetrieving(false));
  };

  const retrievedText = retrieved ? bytesAsText(retrieved) : null;

  return (
    <TabLayout id="vault-secret-page">
      <Flex
        direction={{ default: "column" }}
        className="pf-v6-u-mt-sm pf-v6-u-mr-md"
      >
        {!cryptoAvailable && (
          <Alert
            variant="danger"
            isInline
            title={t("crypto.noWebCrypto")}
            data-cy="vault-secret-no-webcrypto"
          />
        )}
        <Alert
          variant={type === "standard" ? "warning" : "info"}
          isInline
          title={t(`secret.typeInfo.${type}`)}
          data-cy="vault-secret-type-info"
        >
          {t("secret.transportInfo")}
        </Alert>
        <Grid hasGutter>
          <GridItem md={6}>
            <Card isFullHeight data-cy="vault-secret-archive-card">
              <CardTitle component="h2">{t("secret.archiveTitle")}</CardTitle>
              <CardBody>
                <Form
                  id="vault-archive-form"
                  onSubmit={(event) => {
                    event.preventDefault();
                    if (canArchive) setShowConfirm(true);
                  }}
                >
                  {archiveError && (
                    <Alert
                      variant="danger"
                      isInline
                      title={archiveError}
                      data-cy="vault-secret-archive-error"
                    />
                  )}
                  <FormGroup
                    role="radiogroup"
                    label={t("secret.source")}
                    fieldId="vault-archive-source"
                    isInline
                  >
                    <Radio
                      id="vault-archive-source-text"
                      name="vault-archive-source"
                      data-cy="vault-secret-radio-text"
                      label={t("secret.sourceText")}
                      isChecked={source === "text"}
                      onChange={() => setSource("text")}
                    />
                    <Radio
                      id="vault-archive-source-file"
                      name="vault-archive-source"
                      data-cy="vault-secret-radio-file"
                      label={t("secret.sourceFile")}
                      isChecked={source === "file"}
                      onChange={() => setSource("file")}
                    />
                  </FormGroup>
                  {source === "text" ? (
                    <FormGroup
                      label={t("secret.data")}
                      fieldId="vault-archive-text"
                    >
                      <TextArea
                        id="vault-archive-text"
                        data-cy="vault-secret-textarea-data"
                        value={text}
                        onChange={(_event, value) => setText(value)}
                        rows={5}
                        resizeOrientation="vertical"
                        spellCheck={false}
                        autoComplete="off"
                        validated={archiveTooLarge ? "error" : "default"}
                      />
                      {archiveTooLarge && (
                        <HelperText>
                          <HelperTextItem variant="error">
                            {t("crypto.dataTooLarge")}
                          </HelperTextItem>
                        </HelperText>
                      )}
                    </FormGroup>
                  ) : (
                    <FormGroup
                      label={t("secret.file")}
                      fieldId="vault-archive-file"
                    >
                      <Flex alignItems={{ default: "alignItemsCenter" }}>
                        <VaultFileButton
                          dataCy="vault-secret-button-file"
                          label={t("secret.chooseFile")}
                          onFile={onFile}
                        />
                        <Content
                          component="small"
                          id="vault-archive-file"
                          data-cy="vault-secret-file-name"
                        >
                          {file
                            ? t("secret.fileChosen", {
                                name: file.name,
                                size: file.data.length,
                              })
                            : t("secret.noFile")}
                        </Content>
                      </Flex>
                      {fileError && (
                        <HelperText>
                          <HelperTextItem variant="error">
                            {fileError}
                          </HelperTextItem>
                        </HelperText>
                      )}
                    </FormGroup>
                  )}
                  {type === "symmetric" && (
                    <FormGroup
                      label={t("fields.password")}
                      fieldId="vault-archive-password"
                      isRequired
                    >
                      <TextInput
                        id="vault-archive-password"
                        data-cy="vault-secret-textbox-archive-password"
                        type="password"
                        autoComplete="current-password"
                        value={archivePassword}
                        onChange={(_event, value) => setArchivePassword(value)}
                        isRequired
                      />
                      <HelperText>
                        <HelperTextItem>
                          {t("secret.archivePasswordHint")}
                        </HelperTextItem>
                      </HelperText>
                    </FormGroup>
                  )}
                  <ActionGroup>
                    <Button
                      type="submit"
                      data-cy="vault-secret-button-archive"
                      isDisabled={!canArchive}
                      isLoading={isArchiving}
                    >
                      {t("secret.archive")}
                    </Button>
                  </ActionGroup>
                </Form>
              </CardBody>
            </Card>
          </GridItem>
          <GridItem md={6}>
            <Card isFullHeight data-cy="vault-secret-retrieve-card">
              <CardTitle component="h2">{t("secret.retrieveTitle")}</CardTitle>
              <CardBody>
                <Form id="vault-retrieve-form" onSubmit={onRetrieve}>
                  {retrieveError && (
                    <Alert
                      variant="danger"
                      isInline
                      title={retrieveError}
                      data-cy="vault-secret-retrieve-error"
                    />
                  )}
                  {type === "symmetric" && (
                    <FormGroup
                      label={t("fields.password")}
                      fieldId="vault-retrieve-password"
                      isRequired
                    >
                      <TextInput
                        id="vault-retrieve-password"
                        data-cy="vault-secret-textbox-retrieve-password"
                        type="password"
                        autoComplete="current-password"
                        value={retrievePassword}
                        onChange={(_event, value) => setRetrievePassword(value)}
                        isRequired
                      />
                    </FormGroup>
                  )}
                  {type === "asymmetric" && (
                    <FormGroup
                      label={t("secret.privateKey")}
                      fieldId="vault-retrieve-private-key"
                      isRequired
                    >
                      <VaultKeyInput
                        id="vault-retrieve-private-key"
                        dataCy="vault-secret-textarea-private-key"
                        value={privateKey}
                        onChange={setPrivateKey}
                        ariaLabel={t("secret.privateKey")}
                        isPrivate
                      />
                    </FormGroup>
                  )}
                  <ActionGroup>
                    <Button
                      type="submit"
                      data-cy="vault-secret-button-retrieve"
                      isDisabled={!canRetrieve}
                      isLoading={isRetrieving}
                    >
                      {t("secret.retrieve")}
                    </Button>
                  </ActionGroup>
                  {retrieved && (
                    <FormGroup
                      label={t("secret.retrieved")}
                      fieldId="vault-retrieved-data"
                    >
                      {retrieved.length === 0 ? (
                        <Content component="p" data-cy="vault-secret-empty">
                          {t("secret.empty")}
                        </Content>
                      ) : retrievedText !== null ? (
                        <TextArea
                          id="vault-retrieved-data"
                          data-cy="vault-secret-textarea-retrieved"
                          value={retrievedText}
                          readOnlyVariant="default"
                          rows={5}
                          resizeOrientation="vertical"
                          spellCheck={false}
                          className="pf-v6-u-font-family-monospace"
                        />
                      ) : (
                        <Content
                          component="p"
                          id="vault-retrieved-data"
                          data-cy="vault-secret-binary"
                        >
                          {t("secret.binary", { size: retrieved.length })}
                        </Content>
                      )}
                      <Flex className="pf-v6-u-mt-sm">
                        {retrievedText !== null && retrieved.length > 0 && (
                          <Button
                            variant="secondary"
                            size="sm"
                            data-cy="vault-secret-button-copy"
                            onClick={() =>
                              navigator.clipboard
                                ?.writeText(retrievedText)
                                .then(() =>
                                  dispatch(
                                    addAlert({
                                      name: "vault-secret-copied",
                                      title: t("secret.copied"),
                                      variant: "info",
                                    })
                                  )
                                )
                                .catch(() => undefined)
                            }
                          >
                            {t("common:actions.copy")}
                          </Button>
                        )}
                        <Button
                          variant="secondary"
                          size="sm"
                          data-cy="vault-secret-button-download"
                          onClick={() =>
                            download(
                              retrieved,
                              vault.cn +
                                (retrievedText !== null ? ".txt" : ".bin")
                            )
                          }
                        >
                          {t("common:actions.download")}
                        </Button>
                        <Button
                          variant="link"
                          size="sm"
                          data-cy="vault-secret-button-clear"
                          onClick={() => setRetrieved(null)}
                        >
                          {t("secret.hide")}
                        </Button>
                      </Flex>
                    </FormGroup>
                  )}
                </Form>
              </CardBody>
            </Card>
          </GridItem>
        </Grid>
      </Flex>
      <Modal
        data-cy="vault-archive-confirm-modal"
        variant="small"
        isOpen={showConfirm}
        onClose={() => setShowConfirm(false)}
        aria-labelledby="vault-archive-confirm-modal-title"
      >
        <ModalHeader
          title={t("secret.confirmTitle")}
          labelId="vault-archive-confirm-modal-title"
          titleIconVariant="warning"
        />
        <ModalBody>{t("secret.confirmBody", { name: vault.cn })}</ModalBody>
        <ModalFooter>
          <Button
            data-cy="modal-button-archive"
            variant="primary"
            onClick={onArchive}
          >
            {t("secret.archive")}
          </Button>
          <Button
            data-cy="modal-button-cancel"
            variant="link"
            onClick={() => setShowConfirm(false)}
          >
            {t("common:actions.cancel")}
          </Button>
        </ModalFooter>
      </Modal>
    </TabLayout>
  );
};

export default VaultSecret;
