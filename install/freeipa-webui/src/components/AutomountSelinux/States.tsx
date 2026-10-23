import React from "react";
// PatternFly
import {
  Alert,
  AlertActionLink,
  Bullseye,
  Button,
  EmptyState,
  EmptyStateActions,
  EmptyStateBody,
  EmptyStateFooter,
  Spinner,
} from "@patternfly/react-core";
import { ExclamationTriangleIcon } from "@patternfly/react-icons";
// Router
import { Link } from "react-router";
// i18n
import { useTranslation } from "src/i18n";
// Errors
import { FetchBaseQueryError } from "@reduxjs/toolkit/query";
import { SerializedError } from "@reduxjs/toolkit";
import {
  describeError,
  getRpcError,
  IPA_ERROR_CODES,
} from "src/services/rpcErrors";

/** Error of a query or mutation. */
export type RequestError = FetchBaseQueryError | SerializedError | undefined;

/** The request failed because the object does not exist. */
export const isNotFoundError = (error: RequestError): boolean =>
  getRpcError(error)?.code === IPA_ERROR_CODES.NOT_FOUND;

/** Spinner of a page or tab while its data loads. */
export const LoadingState = () => {
  const { t } = useTranslation("automount-selinux");
  return (
    <Bullseye className="pf-v6-u-mt-2xl" data-cy="loading-state">
      <Spinner size="xl" aria-label={t("common:labels.loading")} />
    </Bullseye>
  );
};

/** Details page of an object that does not exist (any more). */
export const NotFoundState = (props: {
  name: string;
  backTo: string;
  backLabel: string;
}) => {
  const { t } = useTranslation("automount-selinux");
  return (
    <EmptyState
      headingLevel="h1"
      titleText={t("common:pages.notFound")}
      icon={ExclamationTriangleIcon}
      status="warning"
      data-cy="not-found-page"
      className="pf-v6-u-mt-2xl"
    >
      <EmptyStateBody>
        {t("states.notFound", { name: props.name })}
      </EmptyStateBody>
      <EmptyStateFooter>
        <EmptyStateActions>
          <Button
            data-cy="not-found-page-button-back"
            variant="link"
            component={(linkProps: object) => (
              <Link {...linkProps} to={props.backTo} />
            )}
          >
            {props.backLabel}
          </Button>
        </EmptyStateActions>
      </EmptyStateFooter>
    </EmptyState>
  );
};

/** Inline error of a failed request with a retry action. */
export const ErrorState = (props: {
  title: string;
  error: RequestError;
  dataCy: string;
  onRetry?: () => void;
}) => {
  const { t } = useTranslation("automount-selinux");
  return (
    <Alert
      isInline
      variant="danger"
      title={props.title}
      data-cy={props.dataCy}
      className="pf-v6-u-my-md"
      actionLinks={
        props.onRetry ? (
          <AlertActionLink
            data-cy={`${props.dataCy}-button-retry`}
            onClick={props.onRetry}
          >
            {t("common:actions.retry")}
          </AlertActionLink>
        ) : undefined
      }
    >
      {describeError(props.error)}
    </Alert>
  );
};
