import React from "react";
// PatternFly
import {
  Button,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Flex,
  Label,
  LabelGroup,
  List,
  ListItem,
  PageSection,
  Skeleton,
  TextArea,
} from "@patternfly/react-core";
import { CheckCircleIcon, MinusCircleIcon } from "@patternfly/react-icons";
// Layouts
import TitleLayout from "src/components/layouts/TitleLayout";
// Components
import VaultErrorState from "src/components/Vaults/VaultErrorState";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// RPC
import {
  useVaultConfigShowQuery,
  useVaultKraIsEnabledQuery,
} from "src/services/rpcVaults";

/** PEM of a DER certificate given as base64. */
const toPem = (base64: string) =>
  "-----BEGIN CERTIFICATE-----\n" +
  (base64.match(/.{1,64}/g) ?? []).join("\n") +
  "\n-----END CERTIFICATE-----\n";

/**
 * Vault configuration (legacy vaultconfig details facet): KRA servers and
 * the KRA transport certificate (copy/download, like
 * `ipa vaultconfig-show --transport-out`), plus the live kra_is_enabled
 * state and the supported transport wrapping algorithms.
 */
const VaultConfig = () => {
  const { t } = useTranslation("vaults");
  const dispatch = useAppDispatch();
  useUpdateRoute({ pathname: "vault-config" });

  const config = useVaultConfigShowQuery();
  const kra = useVaultKraIsEnabledQuery();

  const pem = config.data?.transportCert
    ? toPem(config.data.transportCert)
    : "";

  const refresh = () => {
    config.refetch();
    kra.refetch();
  };

  const onDownload = () => {
    const url = URL.createObjectURL(
      new Blob([pem], { type: "application/x-pem-file" })
    );
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "kra-transport.pem";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  const onCopy = () =>
    navigator.clipboard
      ?.writeText(pem)
      .then(() =>
        dispatch(
          addAlert({
            name: "vault-config-copied",
            title: t("config.copied"),
            variant: "info",
          })
        )
      )
      .catch(() => undefined);

  const loading = <Skeleton screenreaderText={t("common:labels.loading")} />;

  return (
    <div>
      <PageSection hasBodyWrapper={false}>
        <TitleLayout
          id="vault-config-title"
          headingLevel="h1"
          text={t("nav:items.vault-config")}
        />
      </PageSection>
      <PageSection hasBodyWrapper={false}>
        <Flex className="pf-v6-u-mb-md">
          <Button
            variant="secondary"
            size="sm"
            data-cy="vault-config-button-refresh"
            onClick={refresh}
            isDisabled={config.isFetching || kra.isFetching}
          >
            {t("common:actions.refresh")}
          </Button>
        </Flex>
        {config.isError ? (
          <VaultErrorState error={config.error} onRetry={refresh} />
        ) : (
          <DescriptionList isHorizontal data-cy="vault-config">
            <DescriptionListGroup>
              <DescriptionListTerm>{t("config.kraStatus")}</DescriptionListTerm>
              <DescriptionListDescription data-cy="vault-config-kra-status">
                {kra.isFetching && kra.data === undefined ? (
                  loading
                ) : kra.isError ? (
                  t("config.unknown")
                ) : kra.data ? (
                  <Label color="green" icon={<CheckCircleIcon />}>
                    {t("config.kraEnabled")}
                  </Label>
                ) : (
                  <Label color="grey" icon={<MinusCircleIcon />}>
                    {t("config.kraDisabled")}
                  </Label>
                )}
              </DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>
                {t("config.kraServers")}
              </DescriptionListTerm>
              <DescriptionListDescription data-cy="vault-config-kra-servers">
                {config.isLoading ? (
                  loading
                ) : (config.data?.kraServers.length ?? 0) > 0 ? (
                  <List isPlain>
                    {config.data?.kraServers.map((server) => (
                      <ListItem key={server}>{server}</ListItem>
                    ))}
                  </List>
                ) : (
                  t("common:labels.none")
                )}
              </DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>
                {t("config.wrappingAlgorithms")}
              </DescriptionListTerm>
              <DescriptionListDescription data-cy="vault-config-wrapping">
                {config.isLoading ? (
                  loading
                ) : (
                  <LabelGroup>
                    {(config.data?.wrappingSupportedAlgorithms ?? []).map(
                      (algo) => (
                        <Label
                          key={algo}
                          color={
                            algo === config.data?.wrappingDefaultAlgorithm
                              ? "blue"
                              : "grey"
                          }
                        >
                          {algo === config.data?.wrappingDefaultAlgorithm
                            ? t("config.defaultAlgorithm", { name: algo })
                            : algo}
                        </Label>
                      )
                    )}
                  </LabelGroup>
                )}
              </DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>
                {t("config.transportCert")}
              </DescriptionListTerm>
              <DescriptionListDescription>
                {config.isLoading ? (
                  loading
                ) : (
                  <>
                    <TextArea
                      id="vault-config-transport-cert"
                      data-cy="vault-config-textarea-transport-cert"
                      aria-label={t("config.transportCert")}
                      value={pem}
                      readOnlyVariant="default"
                      rows={14}
                      resizeOrientation="vertical"
                      className="pf-v6-u-font-family-monospace"
                    />
                    <Flex className="pf-v6-u-mt-sm">
                      <Button
                        variant="secondary"
                        size="sm"
                        data-cy="vault-config-button-copy"
                        onClick={onCopy}
                        isDisabled={!pem}
                      >
                        {t("common:actions.copy")}
                      </Button>
                      <Button
                        variant="secondary"
                        size="sm"
                        data-cy="vault-config-button-download"
                        onClick={onDownload}
                        isDisabled={!pem}
                      >
                        {t("common:actions.download")}
                      </Button>
                    </Flex>
                  </>
                )}
              </DescriptionListDescription>
            </DescriptionListGroup>
          </DescriptionList>
        )}
      </PageSection>
    </div>
  );
};

export default VaultConfig;
