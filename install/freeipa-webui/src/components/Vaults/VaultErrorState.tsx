import React from "react";
// PatternFly
import {
  Button,
  EmptyState,
  EmptyStateActions,
  EmptyStateBody,
  EmptyStateFooter,
} from "@patternfly/react-core";
import { ExclamationCircleIcon, LockIcon } from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import { describeVaultError, isKraDisabledError } from "./vaultErrors";

interface PropsToVaultErrorState {
  error: unknown;
  onRetry?: () => void;
  /** Title (default: "Cannot load the data"). */
  title?: string;
  dataCy?: string;
}

/** Load error of a vault page; KRA not installed/enabled gets its own text. */
const VaultErrorState = (props: PropsToVaultErrorState) => {
  const { t } = useTranslation("vaults");
  const kraDisabled = isKraDisabledError(props.error);

  return (
    <EmptyState
      headingLevel="h2"
      icon={kraDisabled ? LockIcon : ExclamationCircleIcon}
      status={kraDisabled ? undefined : "danger"}
      titleText={
        kraDisabled
          ? t("errors.kraDisabledTitle")
          : (props.title ?? t("errors.loadFailed"))
      }
      data-cy={props.dataCy ?? "vaults-error"}
    >
      <EmptyStateBody>{describeVaultError(props.error)}</EmptyStateBody>
      {props.onRetry && (
        <EmptyStateFooter>
          <EmptyStateActions>
            <Button
              variant="primary"
              data-cy="vaults-button-retry"
              onClick={props.onRetry}
            >
              {t("common:actions.retry")}
            </Button>
          </EmptyStateActions>
        </EmptyStateFooter>
      )}
    </EmptyState>
  );
};

export default VaultErrorState;
