import React from "react";
// PatternFly
import {
  Alert,
  AlertActionLink,
  Button,
  Content,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// Layouts
import PageLayout from "src/components/layouts/PageLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
import DataSpinner from "src/components/layouts/DataSpinner";
// Components
import StringListInput from "src/components/MiscConfig/StringListInput";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  useRealmDomainsModMutation,
  useRealmDomainsShowQuery,
} from "src/services/rpcMiscConfig";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  canWrite,
  invalidDomainIndexes,
  normalizeDomains,
} from "src/utils/miscConfigUtils";

/**
 * Realm domains (legacy realmdomains.js): the DNS domains associated with
 * the IPA realm. Saving asks whether to check the DNS records of the
 * domains ("Check DNS") or to save without check ("Force update").
 */
const RealmDomains = () => {
  const { t } = useTranslation("misc-config");
  const dispatch = useAppDispatch();
  const ipaDomain = useAppSelector(
    (state) => state.global.environment.domain
  ) as string | undefined;

  const query = useRealmDomainsShowQuery();
  const [saveDomains, saveState] = useRealmDomainsModMutation();

  const original = React.useMemo(() => query.data?.domains ?? [], [query.data]);
  const [domains, setDomains] = React.useState<string[]>(original);
  const [loadedFrom, setLoadedFrom] = React.useState(query.data);
  const [isConfirmOpen, setIsConfirmOpen] = React.useState(false);

  // Server data replaces the local list whenever it is (re)loaded
  if (loadedFrom !== query.data) {
    setLoadedFrom(query.data);
    setDomains(original);
  }

  const normalized = normalizeDomains(domains);
  // Revert also drops empty rows; Save needs a real change
  const isDirty = JSON.stringify(domains) !== JSON.stringify(original);
  const isModified = JSON.stringify(normalized) !== JSON.stringify(original);
  const invalid = invalidDomainIndexes(domains);
  const isWritable = canWrite(query.data?.rights, "associateddomain");
  const isBusy = query.isFetching || saveState.isLoading;

  const onRevert = () => {
    setDomains(original);
    dispatch(
      addAlert({
        name: "realm-domains-reverted",
        title: t("realmDomains.reverted"),
        variant: "success",
      })
    );
  };

  const save = (force: boolean) => {
    setIsConfirmOpen(false);
    saveDomains({ domains: normalized, force })
      .unwrap()
      .then((result) => {
        dispatch(
          addAlert({
            name: "realm-domains-updated",
            title: t("realmDomains.updated"),
            variant: "success",
          })
        );
        result.messages.forEach((message, idx) =>
          dispatch(
            addAlert({
              name: "realm-domains-message-" + idx,
              title: message.message,
              variant: message.type === "error" ? "danger" : "warning",
            })
          )
        );
      })
      .catch((error) => {
        dispatch(
          addAlert({
            name: "realm-domains-error",
            title: describeError(error),
            variant: "danger",
          })
        );
      });
  };

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy="realm-domains-button-refresh"
          isDisabled={isBusy}
          onClick={() => query.refetch()}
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
          data-cy="realm-domains-button-revert"
          isDisabled={!isDirty || isBusy}
          onClick={onRevert}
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
          data-cy="realm-domains-button-save"
          isDisabled={
            !isModified || isBusy || invalid.length > 0 || !isWritable
          }
          isLoading={saveState.isLoading}
          onClick={() => setIsConfirmOpen(true)}
        >
          {t("common:actions.save")}
        </Button>
      ),
    },
  ];

  const confirmModal = (
    <Modal
      variant="small"
      isOpen={isConfirmOpen}
      onClose={() => setIsConfirmOpen(false)}
      data-cy="realm-domains-check-dns-modal"
      aria-labelledby="realm-domains-check-dns-title"
    >
      <ModalHeader
        title={t("realmDomains.checkDnsTitle")}
        labelId="realm-domains-check-dns-title"
      />
      <ModalBody>
        <Content component="p">{t("realmDomains.checkDnsMessage")}</Content>
        <Content component="p" className="pf-v6-u-text-color-subtle">
          {t("realmDomains.checkDnsHelp")}
        </Content>
      </ModalBody>
      <ModalFooter>
        <Button
          variant="primary"
          data-cy="modal-button-check-dns"
          onClick={() => save(false)}
        >
          {t("actions.checkDns")}
        </Button>
        <Button
          variant="secondary"
          data-cy="modal-button-force-update"
          onClick={() => save(true)}
        >
          {t("actions.forceUpdate")}
        </Button>
        <Button
          variant="link"
          data-cy="modal-button-cancel"
          onClick={() => setIsConfirmOpen(false)}
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );

  return (
    <PageLayout
      title={t("realmDomains.title")}
      pathname="realm-domains"
      hasAlerts
      toolbarItems={toolbarItems}
      modals={confirmModal}
    >
      <div className="pf-v6-u-px-lg pf-v6-u-pt-md">
        {query.isError && (
          <Alert
            isInline
            variant="danger"
            title={t("realmDomains.loadError")}
            data-cy="realm-domains-error"
            actionLinks={
              <AlertActionLink
                data-cy="realm-domains-button-retry"
                onClick={() => query.refetch()}
              >
                {t("common:actions.retry")}
              </AlertActionLink>
            }
          >
            {describeError(query.error)}
          </Alert>
        )}
        {query.isLoading ? (
          <DataSpinner />
        ) : (
          !query.isError && (
            <Form
              onSubmit={(event) => event.preventDefault()}
              className="pf-v6-u-w-50-on-lg"
            >
              <FormGroup
                label={t("realmDomains.domains")}
                fieldId="associateddomain"
                role="group"
              >
                <StringListInput
                  id="associateddomain"
                  dataCy="realm-domains-associateddomain"
                  values={domains}
                  onChange={setDomains}
                  itemLabel={(index) =>
                    t("realmDomains.domainLabel", { index })
                  }
                  removeLabel={(domain) =>
                    t("realmDomains.removeDomain", { domain })
                  }
                  addLabel={t("actions.addDomain")}
                  invalidIndexes={invalid}
                  invalidMessage={t("realmDomains.invalid")}
                  lockedValues={ipaDomain ? [ipaDomain] : []}
                  lockedHint={t("realmDomains.ipaDomainLocked")}
                  isReadOnly={!isWritable}
                  emptyText={t("realmDomains.empty")}
                />
                <FormHelperText>
                  <HelperText>
                    <HelperTextItem>
                      {t("realmDomains.domainsHelp")}
                    </HelperTextItem>
                  </HelperText>
                </FormHelperText>
              </FormGroup>
            </Form>
          )
        )}
      </div>
    </PageLayout>
  );
};

export default RealmDomains;
