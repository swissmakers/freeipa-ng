import React from "react";
// PatternFly
import {
  Alert,
  AlertActionCloseButton,
  AlertActionLink,
  Bullseye,
  Button,
  EmptyState,
  EmptyStateActions,
  EmptyStateBody,
  EmptyStateFooter,
  List,
  ListItem,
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
import { describeError, IpaRpcError } from "src/services/rpcErrors";

/** Error of a query or mutation (JSON-RPC errors are rejected). */
export type RequestError = FetchBaseQueryError | SerializedError | undefined;

/** Spinner of a page or tab while its data loads. */
export const LoadingState = () => {
  const { t } = useTranslation("cas-profiles");
  return (
    <Bullseye className="pf-v6-u-mt-2xl">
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
  const { t } = useTranslation("cas-profiles");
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

/**
 * Inline error of a failed request, with an optional retry action. It is
 * scrolled into view when it appears (the form may be scrolled down).
 */
export const ErrorAlert = (props: {
  title: string;
  error: RequestError | IpaRpcError;
  dataCy: string;
  onRetry?: () => void;
  onClose?: () => void;
  className?: string;
}) => {
  const { t } = useTranslation("cas-profiles");
  const ref = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    ref.current?.scrollIntoView?.({ block: "nearest" });
  }, [props.error]);
  return (
    <div ref={ref} className={props.className}>
      <Alert
        isInline
        variant="danger"
        title={props.title}
        data-cy={props.dataCy}
        actionClose={
          props.onClose ? (
            <AlertActionCloseButton
              data-cy={`${props.dataCy}-button-close`}
              aria-label={t("common:actions.close")}
              onClose={props.onClose}
            />
          ) : undefined
        }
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
    </div>
  );
};

/** Objects a batch operation could not process, with the server's reason. */
export const BatchFailuresAlert = (props: {
  title: string;
  failed: { name: string; error: IpaRpcError }[];
  dataCy: string;
}) => (
  <Alert isInline variant="danger" title={props.title} data-cy={props.dataCy}>
    <List isPlain>
      {props.failed.map((item) => (
        <ListItem key={item.name}>
          <strong>{item.name}</strong>: {item.error.message}
        </ListItem>
      ))}
    </List>
  </Alert>
);
