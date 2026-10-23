/**
 * Loading, "not found" and error states of the topology detail pages.
 */
import React from "react";
// PatternFly
import {
  Alert,
  Bullseye,
  Button,
  EmptyState,
  EmptyStateActions,
  EmptyStateFooter,
  PageSection,
  Spinner,
} from "@patternfly/react-core";
import { ExclamationTriangleIcon } from "@patternfly/react-icons";
// Router
import { Link } from "react-router";
// i18n
import { useTranslation } from "src/i18n";
// Errors
import {
  describeError,
  getRpcError,
  IPA_ERROR_CODES,
} from "src/services/rpcErrors";

type AnyError = Parameters<typeof describeError>[0];

export const isNotFound = (error: unknown): boolean =>
  getRpcError(error)?.code === IPA_ERROR_CODES.NOT_FOUND;

export const TopologyPageSpinner = () => {
  const { t } = useTranslation("topology-replication");
  return (
    <Bullseye className="pf-v6-u-mt-4xl">
      <Spinner aria-label={t("common:labels.loading")} />
    </Bullseye>
  );
};

interface TopologyLoadErrorProps {
  error: unknown;
  isNotFound: boolean;
  notFoundText: string;
  title: string;
  backLink: string;
  backText: string;
}

export const TopologyLoadError = (props: TopologyLoadErrorProps) => (
  <PageSection hasBodyWrapper={false}>
    {props.isNotFound ? (
      <EmptyState
        headingLevel="h1"
        icon={ExclamationTriangleIcon}
        titleText={props.notFoundText}
        data-cy="topology-not-found"
      >
        <EmptyStateFooter>
          <EmptyStateActions>
            <Button
              data-cy="topology-not-found-button-back"
              variant="link"
              component={(linkProps: object) => (
                <Link {...linkProps} to={props.backLink} />
              )}
            >
              {props.backText}
            </Button>
          </EmptyStateActions>
        </EmptyStateFooter>
      </EmptyState>
    ) : (
      <Alert
        variant="danger"
        isInline
        title={props.title}
        data-cy="topology-load-error"
      >
        {describeError(props.error as AnyError)}
      </Alert>
    )}
  </PageSection>
);
