import React from "react";
// PatternFly
import {
  Alert,
  AlertActionLink,
  Button,
  Checkbox,
  Form,
  FormGroup,
  Title,
} from "@patternfly/react-core";
// Layouts
import PageLayout from "src/components/layouts/PageLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
import DataSpinner from "src/components/layouts/DataSpinner";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  usePasskeyConfigModMutation,
  usePasskeyConfigShowQuery,
} from "src/services/rpcMiscConfig";
import { describeError } from "src/services/rpcErrors";
// Utils
import { canWrite } from "src/utils/miscConfigUtils";

/**
 * Passkey configuration (legacy passkeyconfig.js): global passkey options,
 * `iparequireuserverification`.
 */
const PasskeyConfig = () => {
  const { t } = useTranslation("misc-config");
  const dispatch = useAppDispatch();

  const query = usePasskeyConfigShowQuery();
  const [saveConfig, saveState] = usePasskeyConfigModMutation();

  const original = query.data?.requireUserVerification ?? false;
  const [requireVerification, setRequireVerification] =
    React.useState(original);
  const [loadedFrom, setLoadedFrom] = React.useState(query.data);

  if (loadedFrom !== query.data) {
    setLoadedFrom(query.data);
    setRequireVerification(original);
  }

  const isModified =
    query.data !== undefined && requireVerification !== original;
  const isWritable = canWrite(query.data?.rights, "iparequireuserverification");
  const isBusy = query.isFetching || saveState.isLoading;

  const onRevert = () => {
    setRequireVerification(original);
    dispatch(
      addAlert({
        name: "passkey-configuration-reverted",
        title: t("passkeyConfig.reverted"),
        variant: "success",
      })
    );
  };

  const onSave = (event?: React.FormEvent) => {
    event?.preventDefault();
    saveConfig(requireVerification)
      .unwrap()
      .then(() =>
        dispatch(
          addAlert({
            name: "passkey-configuration-updated",
            title: t("passkeyConfig.updated"),
            variant: "success",
          })
        )
      )
      .catch((error) =>
        dispatch(
          addAlert({
            name: "passkey-configuration-error",
            title: describeError(error),
            variant: "danger",
          })
        )
      );
  };

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy="passkey-configuration-button-refresh"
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
          data-cy="passkey-configuration-button-revert"
          isDisabled={!isModified || isBusy}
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
          type="submit"
          form="passkey-configuration-form"
          data-cy="passkey-configuration-button-save"
          isDisabled={!isModified || isBusy || !isWritable}
          isLoading={saveState.isLoading}
        >
          {t("common:actions.save")}
        </Button>
      ),
    },
  ];

  return (
    <PageLayout
      title={t("passkeyConfig.title")}
      pathname="passkey-configuration"
      hasAlerts
      toolbarItems={toolbarItems}
    >
      <div className="pf-v6-u-px-lg pf-v6-u-pt-md">
        {query.isError && (
          <Alert
            isInline
            variant="danger"
            title={t("passkeyConfig.loadError")}
            data-cy="passkey-configuration-error"
            actionLinks={
              <AlertActionLink
                data-cy="passkey-configuration-button-retry"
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
            <Form id="passkey-configuration-form" onSubmit={onSave}>
              <Title headingLevel="h2" id="passkey-configuration-options">
                {t("passkeyConfig.options")}
              </Title>
              <FormGroup
                role="group"
                fieldId="iparequireuserverification"
                aria-labelledby="passkey-configuration-options"
              >
                <Checkbox
                  id="iparequireuserverification"
                  name="iparequireuserverification"
                  data-cy="passkey-configuration-checkbox-iparequireuserverification"
                  label={t("passkeyConfig.requireUserVerification")}
                  description={t("passkeyConfig.requireUserVerificationHelp")}
                  isChecked={requireVerification}
                  isDisabled={!isWritable || isBusy}
                  onChange={(_event, checked) =>
                    setRequireVerification(checked)
                  }
                />
              </FormGroup>
            </Form>
          )
        )}
      </div>
    </PageLayout>
  );
};

export default PasskeyConfig;
