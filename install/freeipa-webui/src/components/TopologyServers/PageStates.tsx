import React from "react";
// PatternFly
import {
  Alert,
  AlertActionLink,
  Button,
  EmptyState,
  EmptyStateActions,
  EmptyStateBody,
  EmptyStateFooter,
} from "@patternfly/react-core";
import { SearchIcon } from "@patternfly/react-icons";
// React Router
import { Link } from "react-router";
// RTK
import { FetchBaseQueryError } from "@reduxjs/toolkit/query";
import { SerializedError } from "@reduxjs/toolkit";
// i18n
import { useTranslation } from "src/i18n";
// Errors
import {
  describeError,
  getRpcError,
  IPA_ERROR_CODES,
} from "src/services/rpcErrors";

type QueryError = FetchBaseQueryError | SerializedError | undefined;

/** The query failed because the object does not exist. */
export const isNotFound = (error: QueryError): boolean =>
  getRpcError(error)?.code === IPA_ERROR_CODES.NOT_FOUND;

interface LoadErrorProps {
  title: string;
  error: QueryError;
  onRetry?: () => void;
  dataCy: string;
}

/** Inline error of a failed query, with the server's message. */
export const LoadError = (props: LoadErrorProps) => {
  const { t } = useTranslation("topology-servers");
  return (
    <Alert
      variant="danger"
      isInline
      title={props.title}
      data-cy={props.dataCy}
      actionLinks={
        props.onRetry && (
          <AlertActionLink
            data-cy={props.dataCy + "-button-retry"}
            onClick={props.onRetry}
          >
            {t("common:actions.retry")}
          </AlertActionLink>
        )
      }
    >
      {describeError(props.error)}
    </Alert>
  );
};

interface NotFoundStateProps {
  title: string;
  body: string;
  backTo: string;
  backLabel: string;
  dataCy: string;
}

/** Detail page of an object that does not exist (any more). */
export const NotFoundState = (props: NotFoundStateProps) => (
  <EmptyState
    headingLevel="h1"
    titleText={props.title}
    icon={SearchIcon}
    data-cy={props.dataCy}
  >
    <EmptyStateBody>{props.body}</EmptyStateBody>
    <EmptyStateFooter>
      <EmptyStateActions>
        <Button
          variant="link"
          data-cy={props.dataCy + "-button-back"}
          component={(p) => <Link {...p} to={props.backTo} />}
        >
          {props.backLabel}
        </Button>
      </EmptyStateActions>
    </EmptyStateFooter>
  </EmptyState>
);
