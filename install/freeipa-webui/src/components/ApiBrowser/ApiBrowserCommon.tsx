import React from "react";
// PatternFly
import {
  Alert,
  AlertActionLink,
  Bullseye,
  Content,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  EmptyState,
  EmptyStateActions,
  EmptyStateBody,
  EmptyStateFooter,
  Spinner,
  Title,
} from "@patternfly/react-core";
import { ExclamationTriangleIcon } from "@patternfly/react-icons";
// Router
import { Link } from "react-router";
// Errors
import { FetchBaseQueryError } from "@reduxjs/toolkit/query";
import { SerializedError } from "@reduxjs/toolkit";
import { describeError } from "src/services/rpcErrors";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import {
  apiBrowserPath,
  ApiItemType,
  cleanDoc,
} from "src/utils/apiBrowserUtils";
// Styles
import "./ApiBrowser.css";

/** Error of a query (JSON-RPC errors are rejected). */
export type RequestError = FetchBaseQueryError | SerializedError | undefined;

/** Spinner while metadata loads. */
export const LoadingState = (props: { dataCy: string }) => {
  const { t } = useTranslation("api-browser");
  return (
    <Bullseye className="pf-v6-u-my-lg" data-cy={props.dataCy}>
      <Spinner size="lg" aria-label={t("common:labels.loading")} />
    </Bullseye>
  );
};

/** Inline error of a failed request with a retry action. */
export const ErrorAlert = (props: {
  title: string;
  error: RequestError;
  dataCy: string;
  onRetry?: () => void;
}) => {
  const { t } = useTranslation("api-browser");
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

/** Requested item does not exist (legacy: notification + default view). */
export const NotFoundState = (props: { message: string }) => {
  const { t } = useTranslation("api-browser");
  return (
    <EmptyState
      headingLevel="h2"
      titleText={t("states.notFoundTitle")}
      icon={ExclamationTriangleIcon}
      status="warning"
      data-cy="api-browser-not-found"
    >
      <EmptyStateBody>{props.message}</EmptyStateBody>
      <EmptyStateFooter>
        <EmptyStateActions>
          <Link to={apiBrowserPath()} data-cy="api-browser-link-overview">
            {t("states.backToOverview")}
          </Link>
        </EmptyStateActions>
      </EmptyStateFooter>
    </EmptyState>
  );
};

/** Heading of a details view: "Command user_show" (legacy "Command: "). */
export const ItemTitle = (props: { type: ApiItemType; name: string }) => {
  const { t } = useTranslation("api-browser");
  return (
    <Title
      headingLevel="h2"
      size="2xl"
      className="api-browser__title"
      data-cy="api-browser-title"
    >
      <span className="api-browser__title-type">
        {t(`types.${props.type}`)}
      </span>{" "}
      <span className="api-browser__code">
        <ApiName name={props.name} />
      </span>
    </Title>
  );
};

/** Section heading inside a details view. */
export const SectionTitle = (props: { id: string; children: string }) => (
  <Title headingLevel="h3" size="xl" id={props.id} className="pf-v6-u-mt-xl">
    {props.children}
  </Title>
);

/** Doc string of the server (keeps line breaks and indented examples). */
export const DocText = (props: { text?: string; dataCy?: string }) => {
  const text = cleanDoc(props.text);
  if (!text) return null;
  return (
    <Content component="p" className="api-browser__doc" data-cy={props.dataCy}>
      {text}
    </Content>
  );
};

/**
 * API name that may wrap after its underscores
 * (automember_default_group_remove) instead of in the middle of a word.
 */
export const ApiName = (props: { name: string }) => {
  const parts = props.name.split("_");
  // parts may repeat ("a__b"): key by position in the name
  let offset = 0;
  return (
    <>
      {parts.map((part, index) => {
        const key = offset;
        offset += part.length + 1;
        return (
          <React.Fragment key={key}>
            {part}
            {index < parts.length - 1 && (
              <>
                _<wbr />
              </>
            )}
          </React.Fragment>
        );
      })}
    </>
  );
};

/** Monospace value (API names, patterns, CLI options). */
export const Code = (props: { children: React.ReactNode }) => (
  <code className="api-browser__code">
    {typeof props.children === "string" ? (
      <ApiName name={props.children} />
    ) : (
      props.children
    )}
  </code>
);

/** Link to another item of the browser. */
export const ItemLink = (props: {
  type: ApiItemType;
  name: string;
  object?: string;
  children?: React.ReactNode;
  dataCy?: string;
}) => {
  const to =
    props.type === "param"
      ? apiBrowserPath("param", props.object, props.name)
      : apiBrowserPath(props.type, props.name);
  return (
    <Link to={to} data-cy={props.dataCy}>
      {props.children ?? <Code>{props.name}</Code>}
    </Link>
  );
};

/** Comma separated list of links / values (legacy methods list). */
export const InlineList = (props: {
  items: { key: string; node: React.ReactNode }[];
  dataCy?: string;
}) => (
  <span data-cy={props.dataCy}>
    {props.items.map((item, index) => (
      <React.Fragment key={item.key}>
        {index > 0 && ", "}
        {item.node}
      </React.Fragment>
    ))}
  </span>
);

export interface PropertyRow {
  key: string;
  term: React.ReactNode;
  value: React.ReactNode;
}

/** Name/value list of an item's properties (legacy "properties" rows). */
export const PropertyList = (props: {
  rows: PropertyRow[];
  dataCy?: string;
  "aria-label"?: string;
}) => {
  if (props.rows.length === 0) return null;
  return (
    <DescriptionList
      isCompact
      isHorizontal
      horizontalTermWidthModifier={{ default: "14ch", lg: "26ch" }}
      className="pf-v6-u-mt-md"
      data-cy={props.dataCy}
      aria-label={props["aria-label"]}
    >
      {props.rows.map((row) => (
        <DescriptionListGroup key={row.key}>
          <DescriptionListTerm>{row.term}</DescriptionListTerm>
          <DescriptionListDescription
            data-cy={props.dataCy ? `${props.dataCy}-${row.key}` : undefined}
          >
            {row.value}
          </DescriptionListDescription>
        </DescriptionListGroup>
      ))}
    </DescriptionList>
  );
};
